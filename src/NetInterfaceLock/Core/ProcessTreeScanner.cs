using System.Diagnostics;
using System.Runtime.InteropServices;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

public sealed record ProcessEntrySnapshot(int Pid, int ParentPid, string ImageName, string? ExecutablePath);

public sealed record RunningProcessItem(
    int Pid,
    int ParentPid,
    string ProcessName,
    string ExecutablePath,
    string? PackageFamilyName,
    string? AppContainerSid);

public sealed record ProcessGroupCandidate(
    string SuggestedName,
    string? PackageFamilyName,
    string? AppContainerSid,
    string? InstallDirectory,
    IReadOnlyList<string> ExecutablePaths,
    IReadOnlyList<string> ExcludedSystemPaths);

/// <summary>
/// Сканер запущенных процессов, дерева родитель-потомок, каталога установки и MSIX-метаданных.
/// </summary>
public sealed class ProcessTreeScanner
{
    public IReadOnlyList<RunningProcessItem> GetRunningProcesses()
    {
        var entries = TakeProcessSnapshot();
        var items = new List<RunningProcessItem>();

        foreach (var entry in entries)
        {
            if (entry.Pid <= 4 || string.IsNullOrWhiteSpace(entry.ExecutablePath))
            {
                continue;
            }

            if (SystemBinaryGuard.IsForbiddenSystemBinary(entry.ExecutablePath))
            {
                continue;
            }

            TryGetPackageInfo(entry.Pid, out var pfn, out var sid);
            items.Add(new RunningProcessItem(
                entry.Pid,
                entry.ParentPid,
                Path.GetFileNameWithoutExtension(entry.ExecutablePath),
                entry.ExecutablePath,
                pfn,
                sid));
        }

        return items
            .OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Pid)
            .ToList();
    }

    public ProcessGroupCandidate InspectProcess(int targetPid)
    {
        var entries = TakeProcessSnapshot();
        var candidate = BuildCandidateFromEntries(targetPid, entries, TryGetPackageInfo, ResolvePackageInstallPath);
        return candidate;
    }

    /// <summary>
    /// Чистая тестируемая логика обхода графа процессов без обращения к Win32 Toolhelp.
    /// </summary>
    internal static ProcessGroupCandidate BuildCandidateFromEntries(
        int targetPid,
        IReadOnlyList<ProcessEntrySnapshot> entries,
        TryGetPackageInfoDelegate getPackageInfo,
        Func<string, string?> resolvePackagePath)
    {
        var byPid = entries.ToDictionary(e => e.Pid);
        if (!byPid.TryGetValue(targetPid, out var target))
        {
            throw new InvalidOperationException($"Процесс с PID {targetPid} уже завершился или недоступен.");
        }

        // Поднимаемся к корню приложения, останавливаясь на системных/оболочечных процессах
        var rootPid = target.Pid;
        var visitedUp = new HashSet<int> { rootPid };
        while (byPid.TryGetValue(rootPid, out var current) &&
               byPid.TryGetValue(current.ParentPid, out var parent) &&
               visitedUp.Add(parent.Pid))
        {
            var parentPath = parent.ExecutablePath ?? parent.ImageName;
            if (parent.Pid <= 4 ||
                SystemBinaryGuard.IsTreeAscentBoundary(parentPath) ||
                SystemBinaryGuard.IsForbiddenSystemBinary(parent.ExecutablePath))
            {
                break;
            }

            // Не поднимаемся к несвязанному родителю, если у текущего процесса есть свой пакет или другая несистемная директория
            if (!HaveRelatedContext(current, parent))
            {
                break;
            }

            rootPid = parent.Pid;
        }

        // Собираем всё поддерево от корня (BFS вниз)
        var childrenMap = entries
            .GroupBy(e => e.ParentPid)
            .ToDictionary(g => g.Key, g => g.ToList());

        var treePids = new List<int>();
        var queue = new Queue<int>();
        var seenDown = new HashSet<int>();
        queue.Enqueue(rootPid);
        seenDown.Add(rootPid);

        while (queue.Count > 0)
        {
            var pid = queue.Dequeue();
            treePids.Add(pid);

            if (childrenMap.TryGetValue(pid, out var children))
            {
                foreach (var child in children)
                {
                    if (seenDown.Add(child.Pid))
                    {
                        queue.Enqueue(child.Pid);
                    }
                }
            }
        }

        var executables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string? packageFamilyName = null;
        string? appContainerSid = null;

        if (getPackageInfo(targetPid, out var targetPfn, out var targetSid))
        {
            packageFamilyName = targetPfn;
            appContainerSid = targetSid;
        }
        else if (getPackageInfo(rootPid, out var rootPfn, out var rootSid))
        {
            packageFamilyName = rootPfn;
            appContainerSid = rootSid;
        }

        var rootPath = byPid.TryGetValue(rootPid, out var rootEntry) ? rootEntry.ExecutablePath : target.ExecutablePath;
        var primaryDir = !string.IsNullOrWhiteSpace(rootPath) ? Path.GetDirectoryName(rootPath) : null;
        if (!string.IsNullOrWhiteSpace(packageFamilyName))
        {
            var pkgDir = resolvePackagePath(packageFamilyName);
            if (!string.IsNullOrWhiteSpace(pkgDir))
            {
                primaryDir = pkgDir;
            }
        }

        foreach (var pid in treePids)
        {
            if (!byPid.TryGetValue(pid, out var entry) || string.IsNullOrWhiteSpace(entry.ExecutablePath))
            {
                continue;
            }

            var path = entry.ExecutablePath;
            if (SystemBinaryGuard.IsForbiddenSystemBinary(path))
            {
                excluded.Add(path);
                continue;
            }

            // Не захватываем общие рантаймы (dotnet/java/webview2) из чужих директорий
            if (pid != targetPid &&
                pid != rootPid &&
                SystemBinaryGuard.IsSharedRuntimeBinary(path) &&
                !IsInsideDirectory(path, primaryDir))
            {
                excluded.Add(path);
                continue;
            }

            executables.Add(path);
        }

        if (!string.IsNullOrWhiteSpace(primaryDir) &&
            SystemBinaryGuard.IsSafeInstallDirectoryForScan(primaryDir))
        {
            foreach (var file in SystemBinaryGuard.ScanNonSystemExecutables(primaryDir))
            {
                executables.Add(file);
            }
        }
        else
        {
            primaryDir = null;
        }

        var displayName = TryReadFriendlyProductName(rootPath ?? target.ExecutablePath)
            ?? Path.GetFileNameWithoutExtension(rootPath ?? target.ExecutablePath ?? target.ImageName);

        return new ProcessGroupCandidate(
            displayName,
            packageFamilyName,
            appContainerSid,
            primaryDir,
            executables.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList(),
            excluded.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList());
    }

    public static int CountRunningProcessesForGroup(ProtectedAppGroup group, IReadOnlyList<RunningProcessItem>? snapshot = null)
    {
        var running = snapshot ?? new ProcessTreeScanner().GetRunningProcesses();
        var pathSet = new HashSet<string>(group.ExecutablePaths, StringComparer.OrdinalIgnoreCase);

        return running.Count(p =>
            pathSet.Contains(p.ExecutablePath) ||
            (!string.IsNullOrWhiteSpace(group.PackageFamilyName) &&
             string.Equals(p.PackageFamilyName, group.PackageFamilyName, StringComparison.OrdinalIgnoreCase)));
    }

    internal delegate bool TryGetPackageInfoDelegate(int pid, out string? packageFamilyName, out string? appContainerSid);

    public static bool TryGetPackageInfo(int pid, out string? packageFamilyName, out string? appContainerSid)
    {
        packageFamilyName = null;
        appContainerSid = null;

        var hProcess = ProcessNative.OpenProcess(ProcessNative.ProcessQueryLimitedInformation, false, (uint)pid);
        if (hProcess == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            uint pfnLen = 0;
            var rc = ProcessNative.GetPackageFamilyName(hProcess, ref pfnLen, null);
            if (rc == ProcessNative.ErrorInsufficientBuffer && pfnLen > 1)
            {
                var buffer = new char[pfnLen];
                if (ProcessNative.GetPackageFamilyName(hProcess, ref pfnLen, buffer) == ProcessNative.ErrorSuccess)
                {
                    packageFamilyName = new string(buffer).TrimEnd('\0');
                }
            }

            if (ProcessNative.OpenProcessToken(hProcess, ProcessNative.TokenQuery, out var hToken) && hToken != IntPtr.Zero)
            {
                try
                {
                    if (IsTokenAppContainer(hToken))
                    {
                        appContainerSid = ReadTokenAppContainerSid(hToken)
                            ?? (!string.IsNullOrWhiteSpace(packageFamilyName)
                                ? DeriveAppContainerSid(packageFamilyName)
                                : null);
                    }
                }
                finally
                {
                    _ = ProcessNative.CloseHandle(hToken);
                }
            }

            return !string.IsNullOrWhiteSpace(packageFamilyName) || !string.IsNullOrWhiteSpace(appContainerSid);
        }
        finally
        {
            _ = ProcessNative.CloseHandle(hProcess);
        }
    }

    public static string? DeriveAppContainerSid(string packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName))
        {
            return null;
        }

        var hr = ProcessNative.DeriveAppContainerSidFromAppContainerName(packageFamilyName, out var pSid);
        if (hr != 0 || pSid == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            if (ProcessNative.ConvertSidToStringSidW(pSid, out var strPtr) && strPtr != IntPtr.Zero)
            {
                try
                {
                    return Marshal.PtrToStringUni(strPtr);
                }
                finally
                {
                    _ = ProcessNative.LocalFree(strPtr);
                }
            }
        }
        finally
        {
            _ = ProcessNative.FreeSid(pSid);
        }

        return null;
    }

    public static string? ResolvePackageInstallPath(string packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName))
        {
            return null;
        }

        uint count = 0;
        uint bufferLen = 0;
        var rc = ProcessNative.FindPackagesByPackageFamily(
            packageFamilyName,
            ProcessNative.PackageFilterHead,
            ref count,
            IntPtr.Zero,
            ref bufferLen,
            IntPtr.Zero,
            IntPtr.Zero);

        if (rc != ProcessNative.ErrorInsufficientBuffer || count == 0 || bufferLen == 0)
        {
            return null;
        }

        var fullNamePtrs = Marshal.AllocHGlobal((int)count * IntPtr.Size);
        var charBuffer = Marshal.AllocHGlobal((int)bufferLen * sizeof(char));
        try
        {
            rc = ProcessNative.FindPackagesByPackageFamily(
                packageFamilyName,
                ProcessNative.PackageFilterHead,
                ref count,
                fullNamePtrs,
                ref bufferLen,
                charBuffer,
                IntPtr.Zero);

            if (rc != ProcessNative.ErrorSuccess || count == 0)
            {
                return null;
            }

            var firstNamePtr = Marshal.ReadIntPtr(fullNamePtrs, 0);
            var fullName = Marshal.PtrToStringUni(firstNamePtr);
            if (string.IsNullOrWhiteSpace(fullName))
            {
                return null;
            }

            uint pathLen = 0;
            var pathRc = ProcessNative.GetPackagePathByFullName(fullName, ref pathLen, null);
            if (pathRc != ProcessNative.ErrorInsufficientBuffer || pathLen == 0)
            {
                return null;
            }

            var pathChars = new char[pathLen];
            pathRc = ProcessNative.GetPackagePathByFullName(fullName, ref pathLen, pathChars);
            return pathRc == ProcessNative.ErrorSuccess
                ? new string(pathChars).TrimEnd('\0')
                : null;
        }
        finally
        {
            Marshal.FreeHGlobal(fullNamePtrs);
            Marshal.FreeHGlobal(charBuffer);
        }
    }

    private static unsafe List<ProcessEntrySnapshot> TakeProcessSnapshot()
    {
        var result = new List<ProcessEntrySnapshot>();
        var snapshot = ProcessNative.CreateToolhelp32Snapshot(ProcessNative.Th32csSnapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
        {
            return result;
        }

        try
        {
            var entry = new ProcessNative.PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<ProcessNative.PROCESSENTRY32W>()
            };

            if (!ProcessNative.Process32FirstW(snapshot, ref entry))
            {
                return result;
            }

            do
            {
                var imageName = new string(entry.szExeFile).TrimEnd('\0');
                var exePath = QueryProcessPath((int)entry.th32ProcessID);
                result.Add(new ProcessEntrySnapshot((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, imageName, exePath));
            }
            while (ProcessNative.Process32NextW(snapshot, ref entry));
        }
        finally
        {
            _ = ProcessNative.CloseHandle(snapshot);
        }

        return result;
    }

    private static string? QueryProcessPath(int pid)
    {
        if (pid <= 4)
        {
            return null;
        }

        var hProcess = ProcessNative.OpenProcess(ProcessNative.ProcessQueryLimitedInformation, false, (uint)pid);
        if (hProcess == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            if (ProcessNative.QueryFullProcessImageNameW(hProcess, 0, buffer, ref size) && size > 0)
            {
                return new string(buffer, 0, (int)size);
            }

            return null;
        }
        finally
        {
            _ = ProcessNative.CloseHandle(hProcess);
        }
    }

    private static bool IsTokenAppContainer(IntPtr hToken)
    {
        var ptr = Marshal.AllocHGlobal(sizeof(uint));
        try
        {
            if (ProcessNative.GetTokenInformation(hToken, ProcessNative.TokenIsAppContainer, ptr, sizeof(uint), out _))
            {
                return Marshal.ReadInt32(ptr) != 0;
            }

            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static string? ReadTokenAppContainerSid(IntPtr hToken)
    {
        _ = ProcessNative.GetTokenInformation(hToken, ProcessNative.TokenAppContainerSid, IntPtr.Zero, 0, out var len);
        if (len == 0)
        {
            return null;
        }

        var ptr = Marshal.AllocHGlobal((int)len);
        try
        {
            if (!ProcessNative.GetTokenInformation(hToken, ProcessNative.TokenAppContainerSid, ptr, len, out _))
            {
                return null;
            }

            var info = Marshal.PtrToStructure<ProcessNative.TOKEN_APPCONTAINER_INFORMATION>(ptr);
            if (info.TokenAppContainer == IntPtr.Zero)
            {
                return null;
            }

            if (ProcessNative.ConvertSidToStringSidW(info.TokenAppContainer, out var strPtr) && strPtr != IntPtr.Zero)
            {
                try
                {
                    return Marshal.PtrToStringUni(strPtr);
                }
                finally
                {
                    _ = ProcessNative.LocalFree(strPtr);
                }
            }

            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static bool HaveRelatedContext(ProcessEntrySnapshot child, ProcessEntrySnapshot parent)
    {
        if (string.IsNullOrWhiteSpace(child.ExecutablePath) || string.IsNullOrWhiteSpace(parent.ExecutablePath))
        {
            return false;
        }

        var childDir = Path.GetDirectoryName(child.ExecutablePath);
        var parentDir = Path.GetDirectoryName(parent.ExecutablePath);
        if (string.Equals(childDir, parentDir, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Например, Electron/CEF/updater в подкаталоге общей папки установки
        if (!string.IsNullOrWhiteSpace(parentDir) &&
            SystemBinaryGuard.IsSafeInstallDirectoryForScan(parentDir) &&
            IsInsideDirectory(child.ExecutablePath, parentDir))
        {
            return true;
        }

        return false;
    }

    private static bool IsInsideDirectory(string filePath, string? dirPath)
    {
        if (string.IsNullOrWhiteSpace(dirPath))
        {
            return false;
        }

        var normalizedDir = dirPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return filePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryReadFriendlyProductName(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            return null;
        }

        try
        {
            var info = FileVersionInfo.GetVersionInfo(exePath);
            if (!string.IsNullOrWhiteSpace(info.ProductName))
            {
                return info.ProductName.Trim();
            }

            if (!string.IsNullOrWhiteSpace(info.FileDescription))
            {
                return info.FileDescription.Trim();
            }
        }
        catch
        {
            // Игнорируем сбой чтения FileVersionInfo
        }

        return null;
    }
}

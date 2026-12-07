namespace NetInterfaceLock.Core;

/// <summary>
/// Охрана от добавления критичных системных и общих процессов/каталогов ОС в WFP-блокировку.
/// </summary>
public static class SystemBinaryGuard
{
    private static readonly HashSet<string> ForbiddenBinaryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "conhost.exe",
        "svchost.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "werfault.exe",
        "wermgr.exe",
        "csrss.exe",
        "smss.exe",
        "lsass.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "backgroundtaskhost.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "searchindexer.exe",
        "explorer.exe",
        "smartscreen.exe",
        "curl.exe"
    };

    private static readonly HashSet<string> SharedOutOfDirRuntimeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "rundll32.exe",
        "msiexec.exe",
        "regsvr32.exe",
        "msedgewebview2.exe",
        "dotnet.exe",
        "java.exe",
        "javaw.exe",
        "python.exe",
        "pythonw.exe",
        "node.exe"
    };

    private static readonly HashSet<string> TreeAscentStopNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "wininit.exe",
        "winlogon.exe",
        "userinit.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "windowsterminal.exe"
    };

    public static bool IsForbiddenSystemBinary(string? exePath, string? windowsDirOverride = null)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return true;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(exePath.Trim());
        }
        catch
        {
            return true;
        }

        var fileName = Path.GetFileName(normalized);
        if (string.IsNullOrEmpty(fileName) || ForbiddenBinaryNames.Contains(fileName))
        {
            return true;
        }

        var winDir = NormalizeDir(windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (string.IsNullOrEmpty(winDir))
        {
            winDir = @"C:\Windows\";
        }

        if (IsUnderDirectory(normalized, winDir + "System32\\") ||
            IsUnderDirectory(normalized, winDir + "SysWOW64\\") ||
            IsUnderDirectory(normalized, winDir + "WinSxS\\") ||
            IsUnderDirectory(normalized, winDir + "SystemApps\\") ||
            IsUnderDirectory(normalized, winDir + "servicing\\") ||
            IsUnderDirectory(normalized, winDir + "Microsoft.NET\\"))
        {
            return true;
        }

        var parentDir = NormalizeDir(Path.GetDirectoryName(normalized));
        if (string.Equals(parentDir, winDir, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    public static bool IsSharedRuntimeBinary(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        var fileName = Path.GetFileName(exePath.Trim());
        return SharedOutOfDirRuntimeNames.Contains(fileName);
    }

    public static bool IsTreeAscentBoundary(string? exePathOrName)
    {
        if (string.IsNullOrWhiteSpace(exePathOrName))
        {
            return true;
        }

        var fileName = Path.GetFileName(exePathOrName.Trim());
        return TreeAscentStopNames.Contains(fileName);
    }

    public static bool IsSafeInstallDirectoryForScan(string? dirPath, string? windowsDirOverride = null)
    {
        if (string.IsNullOrWhiteSpace(dirPath))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = NormalizeDir(Path.GetFullPath(dirPath.Trim()));
        }
        catch
        {
            return false;
        }

        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        var root = NormalizeDir(Path.GetPathRoot(normalized));
        if (string.Equals(normalized, root, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var winDir = NormalizeDir(windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (!string.IsNullOrEmpty(winDir) &&
            (string.Equals(normalized, winDir, StringComparison.OrdinalIgnoreCase) || IsUnderDirectory(normalized, winDir)))
        {
            return false;
        }

        var pf = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        var pf86 = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        var commonData = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var localAppData = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        var roamingAppData = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        var userProfile = NormalizeDir(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        var windowsApps = string.IsNullOrEmpty(pf) ? string.Empty : NormalizeDir(Path.Combine(pf, "WindowsApps"));
        var localPrograms = string.IsNullOrEmpty(localAppData) ? string.Empty : NormalizeDir(Path.Combine(localAppData, "Programs"));

        string[] forbiddenExactDirs =
        [
            pf,
            pf86,
            windowsApps,
            commonData,
            localAppData,
            roamingAppData,
            localPrograms,
            userProfile,
            string.IsNullOrEmpty(userProfile) ? string.Empty : NormalizeDir(Path.Combine(userProfile, "Desktop")),
            string.IsNullOrEmpty(userProfile) ? string.Empty : NormalizeDir(Path.Combine(userProfile, "Downloads")),
            string.IsNullOrEmpty(userProfile) ? string.Empty : NormalizeDir(Path.Combine(userProfile, "Documents")),
            string.IsNullOrEmpty(localAppData) ? string.Empty : NormalizeDir(Path.Combine(localAppData, "Temp")),
            NormalizeDir(Path.GetTempPath())
        ];

        foreach (var forbidden in forbiddenExactDirs)
        {
            if (!string.IsNullOrEmpty(forbidden) &&
                string.Equals(normalized, forbidden, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        // Запрещаем C:\Users и C:\Users\<User>
        if (!string.IsNullOrEmpty(userProfile))
        {
            var usersRoot = NormalizeDir(Path.GetDirectoryName(userProfile.TrimEnd('\\')));
            if (!string.IsNullOrEmpty(usersRoot) &&
                string.Equals(normalized, usersRoot, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static IReadOnlyList<string> ScanNonSystemExecutables(string directoryPath)
    {
        if (!Directory.Exists(directoryPath))
        {
            return [];
        }

        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Stack<string>();
        pending.Push(directoryPath);

        while (pending.Count > 0)
        {
            var current = pending.Pop();
            try
            {
                foreach (var file in Directory.EnumerateFiles(current, "*.exe", SearchOption.TopDirectoryOnly))
                {
                    if (!IsForbiddenSystemBinary(file))
                    {
                        results.Add(Path.GetFullPath(file));
                    }
                }

                foreach (var subDir in Directory.EnumerateDirectories(current))
                {
                    pending.Push(subDir);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                // Пропускаем закрытые ACL-подпапки (например, в WindowsApps) без падения всего сканирования
            }
        }

        return results.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
    }

    internal static bool IsUnderDirectory(string path, string dirWithTrailingSlash)
    {
        if (string.IsNullOrEmpty(dirWithTrailingSlash))
        {
            return false;
        }

        return path.StartsWith(dirWithTrailingSlash, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeDir(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var trimmed = path.Trim().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return trimmed + Path.DirectorySeparatorChar;
    }
}

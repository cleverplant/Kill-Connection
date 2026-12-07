using System.Diagnostics;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

public sealed record TerminateGroupResult(int GracefulClosedCount, int ForceKilledCount, IReadOnlyList<string> Errors);

/// <summary>
/// Корректно завершает все процессы защищаемой группы (WM_CLOSE -> ожидание -> Terminate).
/// </summary>
public sealed class ProcessTerminator
{
    public async Task<TerminateGroupResult> TerminateGroupAsync(ProtectedAppGroup group, TimeSpan gracefulTimeout)
    {
        ArgumentNullException.ThrowIfNull(group);

        var running = new ProcessTreeScanner().GetRunningProcesses();
        var pathSet = new HashSet<string>(group.ExecutablePaths, StringComparer.OrdinalIgnoreCase);

        var matchingPids = running
            .Where(p =>
                pathSet.Contains(p.ExecutablePath) ||
                (!string.IsNullOrWhiteSpace(group.PackageFamilyName) &&
                 string.Equals(p.PackageFamilyName, group.PackageFamilyName, StringComparison.OrdinalIgnoreCase)))
            .Select(p => p.Pid)
            .Distinct()
            .ToList();

        if (matchingPids.Count == 0)
        {
            return new TerminateGroupResult(0, 0, []);
        }

        var pidSet = matchingPids.ToHashSet();
        SendCloseToWindows(pidSet);

        var deadline = DateTime.UtcNow + gracefulTimeout;
        var remaining = new List<int>(matchingPids);

        while (DateTime.UtcNow < deadline && remaining.Count > 0)
        {
            await Task.Delay(120).ConfigureAwait(false);
            remaining.RemoveAll(pid => !IsProcessAlive(pid));
        }

        var gracefulCount = matchingPids.Count - remaining.Count;
        var forceCount = 0;
        var errors = new List<string>();

        foreach (var pid in remaining)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                proc.Kill(entireProcessTree: false);
                forceCount++;
            }
            catch (ArgumentException)
            {
                gracefulCount++;
            }
            catch (Exception ex)
            {
                errors.Add($"PID {pid}: {ex.Message}");
            }
        }

        return new TerminateGroupResult(gracefulCount, forceCount, errors);
    }

    private static void SendCloseToWindows(HashSet<int> pids)
    {
        ProcessNative.EnumWindows((hWnd, lParam) =>
        {
            ProcessNative.GetWindowThreadProcessId(hWnd, out var pid);
            if (pid != 0 && pids.Contains((int)pid) && ProcessNative.IsWindowVisible(hWnd))
            {
                ProcessNative.PostMessageW(hWnd, ProcessNative.WmClose, IntPtr.Zero, IntPtr.Zero);
            }

            return true;
        }, IntPtr.Zero);
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch
        {
            return false;
        }
    }
}

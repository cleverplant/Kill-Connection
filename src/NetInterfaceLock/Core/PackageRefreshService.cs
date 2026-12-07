using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

/// <summary>
/// Актуализирует пути к исполняемым файлам MSIX/Desktop Bridge и обычных приложений при обновлениях.
/// </summary>
public sealed class PackageRefreshService
{
    private readonly Func<string, string?> _resolvePackagePath;
    private readonly Func<string, IReadOnlyList<string>> _scanExecutables;

    public PackageRefreshService()
        : this(ProcessTreeScanner.ResolvePackageInstallPath, SystemBinaryGuard.ScanNonSystemExecutables)
    {
    }

    internal PackageRefreshService(
        Func<string, string?> resolvePackagePath,
        Func<string, IReadOnlyList<string>> scanExecutables)
    {
        _resolvePackagePath = resolvePackagePath;
        _scanExecutables = scanExecutables;
    }

    public bool RefreshGroups(IList<ProtectedAppGroup> groups)
    {
        var changed = false;

        foreach (var group in groups)
        {
            if (!string.IsNullOrWhiteSpace(group.PackageFamilyName))
            {
                var actualPackageDir = _resolvePackagePath(group.PackageFamilyName);
                if (!string.IsNullOrWhiteSpace(actualPackageDir))
                {
                    var freshExes = _scanExecutables(actualPackageDir);
                    if (freshExes.Count == 0)
                    {
                        // Защита fail-closed: при пустом скане (например, из-за ACL) не обнуляем прежние пути
                        continue;
                    }

                    var previousInstallDir = group.InstallDirectory;
                    var excludedSet = new HashSet<string>(group.ExcludedExecutablePaths, StringComparer.OrdinalIgnoreCase);
                    var merged = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    foreach (var existingPath in group.ExecutablePaths)
                    {
                        if (!string.IsNullOrWhiteSpace(previousInstallDir) &&
                            IsPathInsideDirectory(existingPath, previousInstallDir))
                        {
                            continue;
                        }

                        if (!excludedSet.Contains(existingPath) && File.Exists(existingPath))
                        {
                            merged.Add(existingPath);
                        }
                    }

                    foreach (var freshExe in freshExes)
                    {
                        if (!excludedSet.Contains(freshExe))
                        {
                            merged.Add(freshExe);
                        }
                    }

                    var sorted = merged.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();

                    if (!string.Equals(previousInstallDir, actualPackageDir, StringComparison.OrdinalIgnoreCase))
                    {
                        group.InstallDirectory = actualPackageDir;
                        changed = true;
                    }

                    if (!SetEqualsIgnoreCase(group.ExecutablePaths, sorted))
                    {
                        group.ExecutablePaths = sorted;
                        changed = true;
                    }

                    continue;
                }
            }

            if (!string.IsNullOrWhiteSpace(group.InstallDirectory) &&
                SystemBinaryGuard.IsSafeInstallDirectoryForScan(group.InstallDirectory) &&
                Directory.Exists(group.InstallDirectory))
            {
                var scanned = _scanExecutables(group.InstallDirectory);
                var excludedSet = new HashSet<string>(group.ExcludedExecutablePaths, StringComparer.OrdinalIgnoreCase);
                var merged = new HashSet<string>(
                    group.ExecutablePaths.Where(p => !excludedSet.Contains(p) && File.Exists(p)),
                    StringComparer.OrdinalIgnoreCase);
                foreach (var exe in scanned)
                {
                    if (!excludedSet.Contains(exe))
                    {
                        merged.Add(exe);
                    }
                }

                var sorted = merged.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
                if (!SetEqualsIgnoreCase(group.ExecutablePaths, sorted))
                {
                    group.ExecutablePaths = sorted;
                    changed = true;
                }
            }
        }

        return changed;
    }

    private static bool IsPathInsideDirectory(string filePath, string directoryPath)
    {
        try
        {
            var fullFile = Path.GetFullPath(filePath);
            var normalizedDir = Path.GetFullPath(directoryPath)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            return fullFile.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static bool SetEqualsIgnoreCase(IReadOnlyList<string> left, IReadOnlyList<string> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        var leftSet = new HashSet<string>(left, StringComparer.OrdinalIgnoreCase);
        return right.All(leftSet.Contains);
    }
}

using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using Xunit;

namespace NetInterfaceLock.Tests;

public sealed class ProcessScannerTests : IDisposable
{
    private readonly string _tempDir;

    public ProcessScannerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"NetInterfaceLockProcTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\conhost.exe", true)]
    [InlineData(@"C:\Windows\SysWOW64\rundll32.exe", true)]
    [InlineData(@"C:\Windows\WinSxS\amd64_pkg\tool.exe", true)]
    [InlineData(@"C:\Windows\SystemApps\Microsoft.Windows.Search\SearchApp.exe", true)]
    [InlineData(@"C:\Windows\explorer.exe", true)]
    [InlineData(@"C:\Windows\System32\curl.exe", true)]
    [InlineData(@"D:\Custom\svchost.exe", true)]
    [InlineData(@"D:\Custom\dllhost.exe", true)]
    [InlineData(@"D:\Custom\RuntimeBroker.exe", true)]
    [InlineData(@"D:\Custom\werfault.exe", true)]
    [InlineData(@"C:\Program Files\MyApp\MyApp.exe", false)]
    [InlineData(@"C:\Program Files\WindowsApps\Telegram.Pkg_1.0_x64__abc\Telegram.exe", false)]
    public void IsForbiddenSystemBinary_EnforcesSystemDirectoriesAndSharedNames(string path, bool expectedForbidden)
    {
        var actual = SystemBinaryGuard.IsForbiddenSystemBinary(path, @"C:\Windows");
        Assert.Equal(expectedForbidden, actual);
    }

    [Fact]
    public void IsSafeInstallDirectoryForScan_RejectsSharedRootsAndAllowsDedicatedSubfolders()
    {
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(@"C:\", @"C:\Windows"));
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(@"C:\Windows", @"C:\Windows"));
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(@"C:\Windows\System32", @"C:\Windows"));
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"C:\Windows"));
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps"),
            @"C:\Windows"));
        Assert.False(SystemBinaryGuard.IsSafeInstallDirectoryForScan(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            @"C:\Windows"));

        Assert.True(SystemBinaryGuard.IsSafeInstallDirectoryForScan(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "MyDedicatedApp"),
            @"C:\Windows"));
        Assert.True(SystemBinaryGuard.IsSafeInstallDirectoryForScan(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps", "Pkg_1.0_x64__abc"),
            @"C:\Windows"));
    }

    [Fact]
    public void BuildCandidateFromEntries_CollectsAppTreeAndDirectoryExes_AndExcludesSystemAndOutOfDirRuntimes()
    {
        var appDir = Path.Combine(_tempDir, "MyApp");
        var subDir = Path.Combine(appDir, "bin");
        Directory.CreateDirectory(subDir);

        var launcher = Path.Combine(appDir, "launcher.exe");
        var mainApp = Path.Combine(appDir, "app.exe");
        var helper = Path.Combine(subDir, "helper.exe");
        var background = Path.Combine(appDir, "updater.exe");
        File.WriteAllText(launcher, string.Empty);
        File.WriteAllText(mainApp, string.Empty);
        File.WriteAllText(helper, string.Empty);
        File.WriteAllText(background, string.Empty);

        var entries = new List<ProcessEntrySnapshot>
        {
            new(10, 4, "explorer.exe", @"C:\Windows\explorer.exe"),
            new(100, 10, "launcher.exe", launcher),
            new(101, 100, "app.exe", mainApp),
            new(102, 101, "helper.exe", helper),
            new(103, 101, "conhost.exe", @"C:\Windows\System32\conhost.exe"),
            new(104, 101, "dotnet.exe", @"C:\Program Files\dotnet\dotnet.exe")
        };

        var candidate = ProcessTreeScanner.BuildCandidateFromEntries(
            101,
            entries,
            (int _, out string? pfn, out string? sid) =>
            {
                pfn = null;
                sid = null;
                return false;
            },
            _ => null);

        Assert.Contains(launcher, candidate.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(mainApp, candidate.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(helper, candidate.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(background, candidate.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(@"C:\Windows\System32\conhost.exe", candidate.ExcludedSystemPaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(@"C:\Program Files\dotnet\dotnet.exe", candidate.ExcludedSystemPaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"C:\Windows\explorer.exe", candidate.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void PackageRefreshService_UpdatesAllNonSystemExes_WhenMsixVersionChanges()
    {
        var v1Dir = Path.Combine(_tempDir, "Pkg_1.0");
        var v2Dir = Path.Combine(_tempDir, "Pkg_2.0");
        var v2Sub = Path.Combine(v2Dir, "worker");
        Directory.CreateDirectory(v1Dir);
        Directory.CreateDirectory(v2Sub);

        var v1Exe = Path.Combine(v1Dir, "Client.exe");
        var v2Exe = Path.Combine(v2Dir, "Client.exe");
        var v2BgExe = Path.Combine(v2Sub, "SyncAgent.exe");
        var v2BlockedName = Path.Combine(v2Dir, "conhost.exe");
        File.WriteAllText(v1Exe, string.Empty);
        File.WriteAllText(v2Exe, string.Empty);
        File.WriteAllText(v2BgExe, string.Empty);
        File.WriteAllText(v2BlockedName, string.Empty);

        var groups = new List<ProtectedAppGroup>
        {
            new()
            {
                Name = "Messenger",
                PackageFamilyName = "Vendor.Messenger_12345",
                InstallDirectory = v1Dir,
                ExecutablePaths = [v1Exe]
            }
        };

        var service = new PackageRefreshService(
            pfn => pfn == "Vendor.Messenger_12345" ? v2Dir : null,
            SystemBinaryGuard.ScanNonSystemExecutables);

        var changed = service.RefreshGroups(groups);

        Assert.True(changed);
        Assert.Equal(v2Dir, groups[0].InstallDirectory);
        Assert.Equal(2, groups[0].ExecutablePaths.Count);
        Assert.Contains(v2Exe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(v2BgExe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(v2BlockedName, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void PackageRefreshService_WhenMsixScanReturnsEmpty_PreservesExistingExecutablePaths()
    {
        var v1Dir = Path.Combine(_tempDir, "Pkg_1.0");
        var v2Dir = Path.Combine(_tempDir, "Pkg_2.0");
        Directory.CreateDirectory(v1Dir);
        Directory.CreateDirectory(v2Dir);

        var v1Exe = Path.Combine(v1Dir, "Client.exe");
        File.WriteAllText(v1Exe, string.Empty);

        var groups = new List<ProtectedAppGroup>
        {
            new()
            {
                Name = "Messenger",
                PackageFamilyName = "Vendor.Messenger_12345",
                InstallDirectory = v1Dir,
                ExecutablePaths = [v1Exe]
            }
        };

        var service = new PackageRefreshService(
            pfn => pfn == "Vendor.Messenger_12345" ? v2Dir : null,
            _ => []);

        var changed = service.RefreshGroups(groups);

        Assert.False(changed);
        Assert.Equal(v1Dir, groups[0].InstallDirectory);
        Assert.Single(groups[0].ExecutablePaths);
        Assert.Equal(v1Exe, groups[0].ExecutablePaths[0], ignoreCase: true);
    }

    [Fact]
    public void PackageRefreshService_WhenMsixUpdates_PreservesExternalExistingExesOutsideOldPackageDir()
    {
        var v1Dir = Path.Combine(_tempDir, "Pkg_1.0");
        var v2Dir = Path.Combine(_tempDir, "Pkg_2.0");
        var externalDir = Path.Combine(_tempDir, "ExternalHelper");
        Directory.CreateDirectory(v1Dir);
        Directory.CreateDirectory(v2Dir);
        Directory.CreateDirectory(externalDir);

        var v1Exe = Path.Combine(v1Dir, "Client.exe");
        var v2Exe = Path.Combine(v2Dir, "Client.exe");
        var externalExistingExe = Path.Combine(externalDir, "Bridge.exe");
        var externalMissingExe = Path.Combine(externalDir, "Removed.exe");
        File.WriteAllText(v1Exe, string.Empty);
        File.WriteAllText(v2Exe, string.Empty);
        File.WriteAllText(externalExistingExe, string.Empty);

        var groups = new List<ProtectedAppGroup>
        {
            new()
            {
                Name = "Messenger",
                PackageFamilyName = "Vendor.Messenger_12345",
                InstallDirectory = v1Dir,
                ExecutablePaths = [v1Exe, externalExistingExe, externalMissingExe]
            }
        };

        var service = new PackageRefreshService(
            pfn => pfn == "Vendor.Messenger_12345" ? v2Dir : null,
            SystemBinaryGuard.ScanNonSystemExecutables);

        var changed = service.RefreshGroups(groups);

        Assert.True(changed);
        Assert.Equal(v2Dir, groups[0].InstallDirectory);
        Assert.Equal(2, groups[0].ExecutablePaths.Count);
        Assert.Contains(v2Exe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(externalExistingExe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(v1Exe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(externalMissingExe, groups[0].ExecutablePaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void CreateSingleExecutable_LeavesInstallDirectoryNull_AndRefreshDoesNotScanSiblingsOrSubfolders()
    {
        var appDir = Path.Combine(_tempDir, "SingleApp");
        var subDir = Path.Combine(appDir, "tools");
        Directory.CreateDirectory(subDir);

        var selectedExe = Path.Combine(appDir, "target.exe");
        var siblingExe = Path.Combine(appDir, "sibling.exe");
        var subExe = Path.Combine(subDir, "helper.exe");
        File.WriteAllText(selectedExe, string.Empty);
        File.WriteAllText(siblingExe, string.Empty);
        File.WriteAllText(subExe, string.Empty);

        var group = ProtectedAppGroup.CreateSingleExecutable(selectedExe);

        Assert.Null(group.InstallDirectory);
        Assert.Equal("target", group.Name);
        Assert.Single(group.ExecutablePaths);
        Assert.Equal(selectedExe, group.ExecutablePaths[0], ignoreCase: true);

        var service = new PackageRefreshService(_ => null, SystemBinaryGuard.ScanNonSystemExecutables);
        var changed = service.RefreshGroups([group]);

        Assert.False(changed);
        Assert.Single(group.ExecutablePaths);
        Assert.DoesNotContain(siblingExe, group.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(subExe, group.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void PackageRefreshService_SkipsExcludedExecutables_InFolderAndMsixRefresh()
    {
        var folder = Path.Combine(_tempDir, "FolderApp");
        Directory.CreateDirectory(folder);
        var mainExe = Path.Combine(folder, "main.exe");
        var updaterExe = Path.Combine(folder, "updater.exe");
        File.WriteAllText(mainExe, string.Empty);
        File.WriteAllText(updaterExe, string.Empty);

        var folderGroup = new ProtectedAppGroup
        {
            Name = "FolderApp",
            InstallDirectory = folder,
            ExecutablePaths = [mainExe],
            ExcludedExecutablePaths = [updaterExe]
        };

        var service = new PackageRefreshService(_ => null, SystemBinaryGuard.ScanNonSystemExecutables);
        var changed = service.RefreshGroups([folderGroup]);

        Assert.False(changed);
        Assert.Single(folderGroup.ExecutablePaths);
        Assert.DoesNotContain(updaterExe, folderGroup.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --single-argument %1", @"C:\Program Files\Google\Chrome\Application\chrome.exe")]
    [InlineData("C:\\Apps\\Browser\\browser.exe \"%1\"", @"C:\Apps\Browser\browser.exe")]
    [InlineData("C:\\Program Files\\Mozilla Firefox\\firefox.exe -url \"%1\"", @"C:\Program Files\Mozilla Firefox\firefox.exe")]
    public void DefaultBrowserDetector_ExtractExecutableFromCommand_ParsesCommandLines(string commandLine, string expectedExe)
    {
        var actual = DefaultBrowserDetector.ExtractExecutableFromCommand(commandLine);
        Assert.Equal(expectedExe, actual);
    }
}

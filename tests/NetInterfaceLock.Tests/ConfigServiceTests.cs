using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using Xunit;

namespace NetInterfaceLock.Tests;

public sealed class ConfigServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ConfigService _service = new();

    public ConfigServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"NetInterfaceLockTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void Load_WhenFileMissing_ReturnsDefaultConfig()
    {
        var path = Path.Combine(_tempDir, "missing.json");

        var config = _service.LoadWithDiagnostics(path, out var warning);

        Assert.Null(warning);
        Assert.True(config.ProtectionEnabled);
        Assert.Equal(TrafficMode.SelectedAdapter, config.TrafficMode);
        Assert.True(config.AutoRebindAdapter);
        Assert.True(config.AllowNameDescriptionRebind);
        Assert.True(config.ProtectDefaultBrowser);
        Assert.False(config.BlockExternalIpv6);
        Assert.Empty(config.AppGroups);
    }

    [Fact]
    public void SaveAtomicAndLoad_RoundTripsAllFields()
    {
        var path = Path.Combine(_tempDir, "config.json");
        var adapterGuid = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var expected = new AppConfig
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.LoopbackOnly,
            AutoRebindAdapter = false,
            AllowNameDescriptionRebind = false,
            ProtectDefaultBrowser = true,
            BlockExternalIpv6 = true,
            StartMinimized = true,
            SelectedAdapter = new AdapterIdentity
            {
                Luid = 1689234567890123UL,
                InterfaceGuid = adapterGuid,
                Name = "Ethernet",
                Description = "Intel(R) Ethernet"
            },
            AppGroups =
            [
                new ProtectedAppGroup
                {
                    Id = groupId,
                    Name = "TestApp",
                    Enabled = false,
                    PackageFamilyName = "Test.Pkg_123",
                    AppContainerSid = "S-1-15-2-1-2-3-4",
                    InstallDirectory = @"C:\Apps\TestApp",
                    ExecutablePaths = [@"C:\Apps\TestApp\app.exe"],
                    ExcludedExecutablePaths = [@"C:\Apps\TestApp\updater.exe"]
                }
            ]
        };

        _service.SaveAtomic(path, expected);
        var actual = _service.LoadWithDiagnostics(path, out var warning);

        Assert.Null(warning);
        Assert.Equal(TrafficMode.LoopbackOnly, actual.TrafficMode);
        Assert.False(actual.AutoRebindAdapter);
        Assert.False(actual.AllowNameDescriptionRebind);
        Assert.True(actual.ProtectDefaultBrowser);
        Assert.True(actual.BlockExternalIpv6);
        Assert.True(actual.StartMinimized);
        Assert.NotNull(actual.SelectedAdapter);
        Assert.Equal(1689234567890123UL, actual.SelectedAdapter!.Luid);
        Assert.Equal(adapterGuid, actual.SelectedAdapter.InterfaceGuid);
        Assert.Equal("Ethernet", actual.SelectedAdapter.Name);
        Assert.Single(actual.AppGroups);
        Assert.Equal(groupId, actual.AppGroups[0].Id);
        Assert.False(actual.AppGroups[0].Enabled);
        Assert.Equal("S-1-15-2-1-2-3-4", actual.AppGroups[0].AppContainerSid);
        Assert.Single(actual.AppGroups[0].ExecutablePaths);
        Assert.Single(actual.AppGroups[0].ExcludedExecutablePaths);
        Assert.Equal(@"C:\Apps\TestApp\updater.exe", actual.AppGroups[0].ExcludedExecutablePaths[0]);
        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
    }

    [Fact]
    public void LoadWithDiagnostics_WhenJsonCorrupt_CreatesBackupAndReturnsDefaults()
    {
        var path = Path.Combine(_tempDir, "config.json");
        File.WriteAllText(path, "{ broken json");

        var config = _service.LoadWithDiagnostics(path, out var warning);

        Assert.NotNull(warning);
        Assert.True(config.ProtectionEnabled);
        Assert.NotEmpty(Directory.GetFiles(_tempDir, "config.json.corrupt.*.bak"));
    }
}

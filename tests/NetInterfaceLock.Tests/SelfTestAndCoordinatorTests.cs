using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using Xunit;

namespace NetInterfaceLock.Tests;

public sealed class SelfTestAndCoordinatorTests : IDisposable
{
    private readonly string _tempDir;

    public SelfTestAndCoordinatorTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"NetInterfaceLockCoordTests_{Guid.NewGuid():N}");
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
    public void EvaluateLoopbackProbe_PassesOnExitZeroAndPayload()
    {
        var result = SelfTestService.EvaluateLoopbackProbe(0, "NETINTERFACELOCK_SELFTEST_OK", string.Empty);
        Assert.True(result.Passed);
    }

    [Fact]
    public void EvaluateOutboundBlockProbe_PassesOnFastAccessDenied()
    {
        var result = SelfTestService.EvaluateOutboundBlockProbe(
            7,
            "curl: (7) Failed to connect to 192.0.2.1 port 80 after 2 ms: Permission denied",
            TimeSpan.FromMilliseconds(18));

        Assert.True(result.Passed);
    }

    [Fact]
    public void EvaluateOutboundBlockProbe_FailsOnExitZeroOrTimeout()
    {
        var leaked = SelfTestService.EvaluateOutboundBlockProbe(0, string.Empty, TimeSpan.FromMilliseconds(15));
        var timedOut = SelfTestService.EvaluateOutboundBlockProbe(
            28,
            "curl: (28) Connection timed out after 2001 milliseconds",
            TimeSpan.FromMilliseconds(2005));

        Assert.False(leaked.Passed);
        Assert.False(timedOut.Passed);
    }

    [Fact]
    public void Coordinator_SyncsDefaultBrowserAndBlockIpv6AndRebindsAdapter_WithoutCallingRealWfp()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var adapterGuid = Guid.NewGuid();
        var configService = new ConfigService();
        configService.SaveAtomic(configPath, new AppConfig
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.SelectedAdapter,
            AutoRebindAdapter = true,
            ProtectDefaultBrowser = true,
            BlockExternalIpv6 = true,
            SelectedAdapter = new AdapterIdentity
            {
                Luid = 100,
                InterfaceGuid = adapterGuid,
                Name = "VPN",
                Description = "Virtual Adapter"
            }
        });

        var fakeMonitor = new FakeNetworkMonitorService([
            new NetworkInterfaceInfo
            {
                Luid = 200,
                InterfaceGuid = adapterGuid,
                Name = "VPN",
                Description = "Virtual Adapter",
                IsUp = true,
                OperationalStatusText = "Up",
                IsIpv6Enabled = false
            }
        ]);
        var fakeWfp = new FakeWfpEngineService();
        var fakeBrowser = new FakeBrowserDetector(new DefaultBrowserInfo
        {
            Name = "TestBrowser",
            ExecutablePath = @"C:\Browsers\Test\browser.exe",
            ExecutablePaths = [@"C:\Browsers\Test\browser.exe", @"C:\Browsers\Test\helper.exe"]
        });

        using var coordinator = new ProtectionCoordinator(
            configPath,
            configService,
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, _ => []),
            fakeBrowser);

        coordinator.Initialize();

        Assert.True(fakeWfp.OrphanCleanupCalled);
        Assert.NotNull(fakeWfp.LastPlan);
        Assert.Equal(200UL, fakeWfp.LastPlan!.AllowedAdapterLuid);
        Assert.True(fakeWfp.LastPlan.BlockExternalIpv6);
        Assert.Contains(@"C:\Browsers\Test\browser.exe", fakeWfp.LastPlan.ExecutablePaths);
        Assert.Contains(@"C:\Browsers\Test\helper.exe", fakeWfp.LastPlan.ExecutablePaths);
        Assert.Equal(TrayStatus.Green, coordinator.CurrentStatus.TrayStatus);
        Assert.NotNull(coordinator.CurrentStatus.RebindNotice);
        Assert.Equal(200UL, coordinator.Config.SelectedAdapter!.Luid);
    }

    [Fact]
    public void Coordinator_LoopbackOnlyMode_SetsGreenTrayAndNullAdapterLuid()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var fakeMonitor = new FakeNetworkMonitorService([]);
        var fakeWfp = new FakeWfpEngineService();

        using var coordinator = new ProtectionCoordinator(
            configPath,
            new ConfigService(),
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, _ => []),
            new FakeBrowserDetector(null));

        coordinator.Initialize();
        coordinator.AddGroup(new ProtectedAppGroup
        {
            Name = "LocalOnly",
            ExecutablePaths = [@"C:\Apps\local.exe"]
        });
        coordinator.SetTrafficMode(TrafficMode.LoopbackOnly);

        Assert.Equal(TrayStatus.Green, coordinator.CurrentStatus.TrayStatus);
        Assert.Null(fakeWfp.LastPlan!.AllowedAdapterLuid);
        Assert.Equal(TrafficMode.LoopbackOnly, fakeWfp.LastPlan.TrafficMode);
    }

    [Fact]
    public void Coordinator_EmergencyReset_ClearsWfpAndSetsGrayTray()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var fakeMonitor = new FakeNetworkMonitorService([]);
        var fakeWfp = new FakeWfpEngineService();

        using var coordinator = new ProtectionCoordinator(
            configPath,
            new ConfigService(),
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, _ => []),
            new FakeBrowserDetector(null));

        coordinator.Initialize();
        coordinator.EmergencyReset();

        Assert.True(fakeWfp.EmergencyResetCalled);
        Assert.False(coordinator.Config.ProtectionEnabled);
        Assert.Equal(TrayStatus.Gray, coordinator.CurrentStatus.TrayStatus);
    }

    [Fact]
    public void Coordinator_WhenAdapterDisconnectsViaEvent_SwitchesToRedFailClosed()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var adapterGuid = Guid.NewGuid();
        var adapter = new NetworkInterfaceInfo
        {
            Luid = 555,
            InterfaceGuid = adapterGuid,
            Name = "Wi-Fi",
            Description = "Intel Wi-Fi",
            IsUp = true,
            OperationalStatusText = "Up",
            IsIpv6Enabled = true
        };

        var fakeMonitor = new FakeNetworkMonitorService([adapter]);
        var fakeWfp = new FakeWfpEngineService();

        using var coordinator = new ProtectionCoordinator(
            configPath,
            new ConfigService(),
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, _ => []),
            new FakeBrowserDetector(null));

        coordinator.Initialize();
        coordinator.AddGroup(new ProtectedAppGroup
        {
            Name = "Client",
            ExecutablePaths = [@"C:\Apps\client.exe"]
        });
        coordinator.SelectAdapter(adapter);
        Assert.Equal(TrayStatus.Green, coordinator.CurrentStatus.TrayStatus);

        fakeMonitor.SetAdapters([adapter with { IsUp = false, OperationalStatusText = "Down" }]);
        Assert.Equal(TrayStatus.Red, coordinator.CurrentStatus.TrayStatus);

        fakeMonitor.SetAdapters([]);
        Assert.Equal(TrayStatus.Red, coordinator.CurrentStatus.TrayStatus);
        Assert.Null(fakeWfp.LastPlan!.AllowedAdapterLuid);
    }

    [Fact]
    public void Coordinator_InvokesStateChangedOutsideGateLock_AllowingConcurrentCallsWithoutDeadlock()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var fakeMonitor = new FakeNetworkMonitorService([]);
        var fakeWfp = new FakeWfpEngineService();

        using var coordinator = new ProtectionCoordinator(
            configPath,
            new ConfigService(),
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, _ => []),
            new FakeBrowserDetector(null));

        coordinator.Initialize();

        var crossThreadCompleted = false;
        var reentrantReadCompleted = false;
        coordinator.StateChanged += (_, _) =>
        {
            if (reentrantReadCompleted)
            {
                return;
            }

            reentrantReadCompleted = true;
            // Имитация вызова UI с другого потока при активном обработчике StateChanged: если _gate удерживался бы, Task.Wait вызвал бы deadlock
            var t = Task.Run(() => coordinator.SetBlockExternalIpv6(true));
            crossThreadCompleted = t.Wait(TimeSpan.FromSeconds(2));
        };

        coordinator.SetProtectionEnabled(false);

        Assert.True(reentrantReadCompleted);
        Assert.True(crossThreadCompleted);
        Assert.True(coordinator.Config.BlockExternalIpv6);
    }

    [Fact]
    public void Coordinator_RemoveExecutableFromGroup_UpdatesWfpPlanAndRemovesEmptyGroup()
    {
        var configPath = Path.Combine(_tempDir, "config.json");
        var appDir = Path.Combine(_tempDir, "Suite");
        Directory.CreateDirectory(appDir);
        var exe1 = Path.Combine(appDir, "main.exe");
        var exe2 = Path.Combine(appDir, "updater.exe");
        File.WriteAllText(exe1, string.Empty);
        File.WriteAllText(exe2, string.Empty);

        var fakeMonitor = new FakeNetworkMonitorService([]);
        var fakeWfp = new FakeWfpEngineService();

        using var coordinator = new ProtectionCoordinator(
            configPath,
            new ConfigService(),
            fakeMonitor,
            fakeWfp,
            new PackageRefreshService(_ => null, SystemBinaryGuard.ScanNonSystemExecutables),
            new FakeBrowserDetector(null));

        coordinator.Initialize();
        var groupId = Guid.NewGuid();
        coordinator.AddGroup(new ProtectedAppGroup
        {
            Id = groupId,
            Name = "Suite",
            InstallDirectory = appDir,
            ExecutablePaths = [exe1, exe2]
        });

        coordinator.RemoveExecutableFromGroup(groupId, exe2);

        Assert.Single(coordinator.Config.AppGroups);
        Assert.Equal([exe1], coordinator.Config.AppGroups[0].ExecutablePaths);
        Assert.Contains(exe2, coordinator.Config.AppGroups[0].ExcludedExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(exe1, fakeWfp.LastPlan!.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(exe2, fakeWfp.LastPlan.ExecutablePaths, StringComparer.OrdinalIgnoreCase);

        // При обновлении каталога удалённый updater.exe не возвращается
        coordinator.RefreshAndSync(rescanPackagesAndBrowser: true);
        Assert.Single(coordinator.Config.AppGroups[0].ExecutablePaths);

        // Удаление последнего .exe удаляет саму группу (если нет AppContainer SID)
        coordinator.RemoveExecutableFromGroup(groupId, exe1);
        Assert.Empty(coordinator.Config.AppGroups);
        Assert.Empty(fakeWfp.LastPlan!.ExecutablePaths);
    }

    private sealed class FakeNetworkMonitorService(IReadOnlyList<NetworkInterfaceInfo> adapters) : INetworkMonitorService
    {
        private IReadOnlyList<NetworkInterfaceInfo> _adapters = adapters;
        public event EventHandler? InterfacesChanged;
        public void StartMonitoring() { }
        public IReadOnlyList<NetworkInterfaceInfo> GetAdapters() => _adapters;
        public void SetAdapters(IReadOnlyList<NetworkInterfaceInfo> next)
        {
            _adapters = next;
            InterfacesChanged?.Invoke(this, EventArgs.Empty);
        }
        public void Dispose() => InterfacesChanged = null;
    }

    private sealed class FakeWfpEngineService : IWfpEngineService
    {
        public ProtectionPlan? LastPlan { get; private set; }
        public bool OrphanCleanupCalled { get; private set; }
        public bool EmergencyResetCalled { get; private set; }

        public WfpSyncResult SyncRules(ProtectionPlan plan)
        {
            LastPlan = plan;
            return new WfpSyncResult(WfpFilterSpecBuilder.Build(plan).Count, []);
        }

        public void DisableProtection() { }
        public void EmergencyReset() => EmergencyResetCalled = true;
        public void CleanupOrphanedSelfTestFilters() => OrphanCleanupCalled = true;
    }

    private sealed class FakeBrowserDetector(DefaultBrowserInfo? info) : IDefaultBrowserDetector
    {
        public DefaultBrowserInfo? Detect() => info;
    }
}

using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

/// <summary>
/// Координатор состояния защиты: связывает конфигурацию, мониторинг адаптеров, MSIX/браузер и движок WFP.
/// </summary>
public sealed class ProtectionCoordinator : IDisposable
{
    private readonly object _gate = new();
    private readonly string _configPath;
    private readonly ConfigService _configService;
    private readonly INetworkMonitorService _networkMonitor;
    private readonly IWfpEngineService _wfpEngine;
    private readonly PackageRefreshService _packageRefresh;
    private readonly IDefaultBrowserDetector _browserDetector;
    private bool _disposed;

    public ProtectionCoordinator(
        string configPath,
        ConfigService configService,
        INetworkMonitorService networkMonitor,
        IWfpEngineService wfpEngine,
        PackageRefreshService packageRefresh,
        IDefaultBrowserDetector browserDetector)
    {
        _configPath = configPath;
        _configService = configService;
        _networkMonitor = networkMonitor;
        _wfpEngine = wfpEngine;
        _packageRefresh = packageRefresh;
        _browserDetector = browserDetector;
    }

    public AppConfig Config { get; private set; } = new();
    public IReadOnlyList<NetworkInterfaceInfo> CurrentAdapters { get; private set; } = [];
    public ProtectionStatusSnapshot CurrentStatus { get; private set; } = new();
    public DefaultBrowserInfo? CurrentDefaultBrowser { get; private set; }
    public string? StartupLoadWarning { get; private set; }

    public event EventHandler<ProtectionStatusSnapshot>? StateChanged;

    public void Initialize()
    {
        ProtectionStatusSnapshot snapshot;
        lock (_gate)
        {
            Config = _configService.LoadWithDiagnostics(_configPath, out var warning);
            StartupLoadWarning = warning;

            try
            {
                _wfpEngine.CleanupOrphanedSelfTestFilters();
            }
            catch (Exception ex)
            {
                StartupLoadWarning = AppendWarning(StartupLoadWarning, $"Очистка тестовых фильтров WFP: {ex.Message}");
            }

            _networkMonitor.InterfacesChanged += OnNetworkInterfacesChanged;
            _networkMonitor.StartMonitoring();
            snapshot = RefreshAndSyncCore(rescanPackagesAndBrowser: true);
        }

        StateChanged?.Invoke(this, snapshot);
    }

    public void RefreshAndSync(bool rescanPackagesAndBrowser = true)
    {
        ProtectionStatusSnapshot? snapshot;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            snapshot = RefreshAndSyncCore(rescanPackagesAndBrowser);
        }

        StateChanged?.Invoke(this, snapshot);
    }

    public void SetProtectionEnabled(bool enabled) => MutateConfig(c => c.ProtectionEnabled = enabled, rescan: false);

    public void SetTrafficMode(TrafficMode mode) => MutateConfig(c => c.TrafficMode = mode, rescan: false);

    public void SetAutoRebind(bool enabled) => MutateConfig(c => c.AutoRebindAdapter = enabled, rescan: false);

    public void SetProtectDefaultBrowser(bool enabled) => MutateConfig(c => c.ProtectDefaultBrowser = enabled, rescan: enabled);

    public void SetBlockExternalIpv6(bool enabled) => MutateConfig(c => c.BlockExternalIpv6 = enabled, rescan: false);

    public void SelectAdapter(NetworkInterfaceInfo adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        MutateConfig(c =>
        {
            c.TrafficMode = TrafficMode.SelectedAdapter;
            c.SelectedAdapter = new AdapterIdentity
            {
                Luid = adapter.Luid,
                InterfaceGuid = adapter.InterfaceGuid,
                Name = adapter.Name,
                Description = adapter.Description
            };
        }, rescan: false);
    }

    public void AddGroup(ProtectedAppGroup group)
    {
        ArgumentNullException.ThrowIfNull(group);
        MutateConfig(c =>
        {
            var existing = c.AppGroups.FirstOrDefault(g =>
                !string.IsNullOrWhiteSpace(group.PackageFamilyName) &&
                string.Equals(g.PackageFamilyName, group.PackageFamilyName, StringComparison.OrdinalIgnoreCase));

            if (existing is not null)
            {
                existing.Enabled = group.Enabled;
                existing.InstallDirectory = group.InstallDirectory;
                existing.AppContainerSid = group.AppContainerSid;
                var merged = new HashSet<string>(existing.ExecutablePaths, StringComparer.OrdinalIgnoreCase);
                foreach (var p in group.ExecutablePaths)
                {
                    merged.Add(p);
                    existing.ExcludedExecutablePaths.RemoveAll(e => string.Equals(e, p, StringComparison.OrdinalIgnoreCase));
                }
                existing.ExecutablePaths = merged.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
            }
            else
            {
                c.AppGroups.Add(group);
            }
        }, rescan: false);
    }

    public void SetGroupEnabled(Guid groupId, bool enabled)
    {
        MutateConfig(c =>
        {
            var group = c.AppGroups.FirstOrDefault(g => g.Id == groupId);
            if (group is not null)
            {
                group.Enabled = enabled;
            }
        }, rescan: false);
    }

    public void RemoveGroup(Guid groupId)
    {
        MutateConfig(c =>
        {
            c.AppGroups.RemoveAll(g => g.Id == groupId);
        }, rescan: false);
    }

    public void RemoveExecutableFromGroup(Guid groupId, string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return;
        }

        MutateConfig(c =>
        {
            var group = c.AppGroups.FirstOrDefault(g => g.Id == groupId);
            if (group is null)
            {
                return;
            }

            var removed = group.ExecutablePaths.RemoveAll(
                p => string.Equals(p, executablePath, StringComparison.OrdinalIgnoreCase));
            if (removed == 0)
            {
                return;
            }

            if ((!string.IsNullOrWhiteSpace(group.InstallDirectory) || !string.IsNullOrWhiteSpace(group.PackageFamilyName)) &&
                !group.ExcludedExecutablePaths.Contains(executablePath, StringComparer.OrdinalIgnoreCase))
            {
                group.ExcludedExecutablePaths.Add(executablePath);
            }

            if (group.ExecutablePaths.Count == 0 && string.IsNullOrWhiteSpace(group.AppContainerSid))
            {
                c.AppGroups.RemoveAll(g => g.Id == groupId);
            }
        }, rescan: false);
    }

    public void EmergencyReset()
    {
        ProtectionStatusSnapshot snapshot;
        lock (_gate)
        {
            _wfpEngine.EmergencyReset();
            Config.ProtectionEnabled = false;
            _configService.SaveAtomic(_configPath, Config);
            CurrentAdapters = _networkMonitor.GetAdapters();
            snapshot = new ProtectionStatusSnapshot
            {
                TrayStatus = TrayStatus.Gray,
                StatusSummary = "Аварийный сброс выполнен: все правила NetInterfaceLock удалены.",
                ActiveFilterCount = 0,
                DefaultBrowser = CurrentDefaultBrowser
            };
            CurrentStatus = snapshot;
        }

        StateChanged?.Invoke(this, snapshot);
    }

    private void MutateConfig(Action<AppConfig> mutator, bool rescan)
    {
        ProtectionStatusSnapshot? snapshot;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            mutator(Config);
            _configService.SaveAtomic(_configPath, Config);
            snapshot = RefreshAndSyncCore(rescan);
        }

        StateChanged?.Invoke(this, snapshot);
    }

    private ProtectionStatusSnapshot RefreshAndSyncCore(bool rescanPackagesAndBrowser)
    {
        var configDirty = false;
        var warnings = new List<string>();
        string? rebindNotice = null;

        CurrentAdapters = _networkMonitor.GetAdapters();

        AdapterMatchResult matchResult = new();
        if (Config.TrafficMode == TrafficMode.SelectedAdapter && Config.SelectedAdapter is not null)
        {
            matchResult = AdapterRebindResolver.Resolve(
                Config.SelectedAdapter,
                CurrentAdapters,
                Config.AutoRebindAdapter,
                Config.AllowNameDescriptionRebind);

            if (matchResult.WasRebound && matchResult.Adapter is not null)
            {
                var a = matchResult.Adapter;
                Config.SelectedAdapter = new AdapterIdentity
                {
                    Luid = a.Luid,
                    InterfaceGuid = a.InterfaceGuid,
                    Name = a.Name,
                    Description = a.Description
                };
                configDirty = true;
                rebindNotice = $"Адаптер перепривязан ({matchResult.MatchKind}): {a.Name} [LUID {a.Luid}]";
            }
        }

        if (rescanPackagesAndBrowser)
        {
            if (_packageRefresh.RefreshGroups(Config.AppGroups))
            {
                configDirty = true;
            }

            CurrentDefaultBrowser = Config.ProtectDefaultBrowser
                ? _browserDetector.Detect()
                : null;
        }
        else if (!Config.ProtectDefaultBrowser)
        {
            CurrentDefaultBrowser = null;
        }

        if (Config.ProtectDefaultBrowser && CurrentDefaultBrowser is null)
        {
            warnings.Add("Не удалось определить системный браузер по умолчанию для HTTPS.");
        }

        if (configDirty)
        {
            _configService.SaveAtomic(_configPath, Config);
        }

        var plan = BuildPlan(matchResult);
        var appliedFilterCount = 0;
        var wfpFailed = false;

        try
        {
            if (Config.ProtectionEnabled)
            {
                var syncResult = _wfpEngine.SyncRules(plan);
                appliedFilterCount = syncResult.AppliedFilterCount;
                warnings.AddRange(syncResult.Warnings);
            }
            else
            {
                _wfpEngine.DisableProtection();
            }
        }
        catch (Exception ex)
        {
            wfpFailed = true;
            warnings.Add($"Ошибка WFP: {ex.Message}");
        }

        var (trayStatus, summary) = EvaluateStatus(matchResult, wfpFailed, appliedFilterCount);

        var snapshot = new ProtectionStatusSnapshot
        {
            TrayStatus = trayStatus,
            StatusSummary = summary,
            ResolvedAdapter = matchResult.Adapter,
            RebindNotice = rebindNotice,
            ActiveFilterCount = appliedFilterCount,
            DefaultBrowser = CurrentDefaultBrowser,
            Warnings = warnings
        };

        CurrentStatus = snapshot;
        return snapshot;
    }

    private ProtectionPlan BuildPlan(AdapterMatchResult matchResult)
    {
        var executables = new List<string>();
        var sids = new List<string>();

        foreach (var group in Config.AppGroups.Where(g => g.Enabled))
        {
            executables.AddRange(group.ExecutablePaths);
            if (!string.IsNullOrWhiteSpace(group.AppContainerSid))
            {
                sids.Add(group.AppContainerSid);
            }
        }

        if (Config.ProtectDefaultBrowser && CurrentDefaultBrowser is not null)
        {
            executables.AddRange(CurrentDefaultBrowser.ExecutablePaths);
            if (!string.IsNullOrWhiteSpace(CurrentDefaultBrowser.AppContainerSid))
            {
                sids.Add(CurrentDefaultBrowser.AppContainerSid);
            }
        }

        ulong? allowedLuid = Config.TrafficMode == TrafficMode.SelectedAdapter && matchResult.IsFound
            ? matchResult.Adapter!.Luid
            : null;

        return new ProtectionPlan
        {
            ProtectionEnabled = Config.ProtectionEnabled,
            TrafficMode = Config.TrafficMode,
            AllowedAdapterLuid = allowedLuid,
            BlockExternalIpv6 = Config.BlockExternalIpv6,
            ExecutablePaths = executables,
            AppContainerSids = sids
        };
    }

    private (TrayStatus Status, string Summary) EvaluateStatus(
        AdapterMatchResult matchResult,
        bool wfpFailed,
        int appliedFilterCount)
    {
        if (!Config.ProtectionEnabled)
        {
            return (TrayStatus.Gray, "Защита отключена пользователем.");
        }

        if (wfpFailed)
        {
            return (TrayStatus.Red, "Ошибка применения правил WFP.");
        }

        if (Config.TrafficMode == TrafficMode.LoopbackOnly)
        {
            return (TrayStatus.Green, $"Защита активна: Только Loopback (фильтров: {appliedFilterCount}).");
        }

        if (Config.SelectedAdapter is null)
        {
            return (TrayStatus.Red, "Разрешённый интерфейс не выбран — внешний трафик перекрыт (fail-closed).");
        }

        if (!matchResult.IsFound)
        {
            return (TrayStatus.Red, $"Адаптер «{Config.SelectedAdapter.Name}» не найден — внешний трафик перекрыт.");
        }

        var adapter = matchResult.Adapter!;
        if (!adapter.IsUp)
        {
            return (TrayStatus.Red, $"Адаптер «{adapter.Name}» отключён ({adapter.OperationalStatusText}) — трафик перекрыт.");
        }

        return (TrayStatus.Green, $"Защита активна: {adapter.Name} (фильтров: {appliedFilterCount}).");
    }

    private void OnNetworkInterfacesChanged(object? sender, EventArgs e)
    {
        RefreshAndSync(rescanPackagesAndBrowser: false);
    }

    private static string AppendWarning(string? current, string addition) =>
        string.IsNullOrWhiteSpace(current) ? addition : $"{current}\n{addition}";

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _networkMonitor.InterfacesChanged -= OnNetworkInterfacesChanged;
        }

        _networkMonitor.Dispose();
    }
}

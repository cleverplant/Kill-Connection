namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Три состояния иконки в системном трее.
/// </summary>
public enum TrayStatus
{
    Green = 0,
    Red = 1,
    Gray = 2
}

/// <summary>
/// Информация о системном браузере по умолчанию для протокола HTTPS.
/// </summary>
public sealed record DefaultBrowserInfo
{
    public string Name { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string? PackageFamilyName { get; init; }
    public string? AppContainerSid { get; init; }
    public string? InstallDirectory { get; init; }
    public IReadOnlyList<string> ExecutablePaths { get; init; } = [];
}

/// <summary>
/// План фильтрации, передаваемый в движок WFP.
/// </summary>
public sealed record ProtectionPlan
{
    public bool ProtectionEnabled { get; init; }
    public TrafficMode TrafficMode { get; init; }
    public ulong? AllowedAdapterLuid { get; init; }
    public bool BlockExternalIpv6 { get; init; }
    public IReadOnlyList<string> ExecutablePaths { get; init; } = [];
    public IReadOnlyList<string> AppContainerSids { get; init; } = [];
}

/// <summary>
/// Итоговый снимок состояния защиты для UI и трея.
/// </summary>
public sealed record ProtectionStatusSnapshot
{
    public TrayStatus TrayStatus { get; init; }
    public string StatusSummary { get; init; } = string.Empty;
    public NetworkInterfaceInfo? ResolvedAdapter { get; init; }
    public string? RebindNotice { get; init; }
    public int ActiveFilterCount { get; init; }
    public DefaultBrowserInfo? DefaultBrowser { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
}

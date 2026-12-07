namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Корневая конфигурация утилиты, сохраняемая в config.json рядом с исполняемым файлом.
/// </summary>
public sealed class AppConfig
{
    public bool ProtectionEnabled { get; set; } = true;
    public TrafficMode TrafficMode { get; set; } = TrafficMode.SelectedAdapter;
    public bool AutoRebindAdapter { get; set; } = true;
    public bool AllowNameDescriptionRebind { get; set; } = true;
    public AdapterIdentity? SelectedAdapter { get; set; }
    public bool ProtectDefaultBrowser { get; set; } = true;
    public bool BlockExternalIpv6 { get; set; } = false;
    public bool StartMinimized { get; set; } = false;
    public List<ProtectedAppGroup> AppGroups { get; set; } = [];
}

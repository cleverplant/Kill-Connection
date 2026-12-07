namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Снимок параметров сетевого адаптера ОС.
/// </summary>
public sealed record NetworkInterfaceInfo
{
    public ulong Luid { get; init; }
    public Guid InterfaceGuid { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public bool IsUp { get; init; }
    public string OperationalStatusText { get; init; } = string.Empty;
    public bool IsIpv6Enabled { get; init; }
    public bool IsLoopback { get; init; }
    public uint InterfaceType { get; init; }
}

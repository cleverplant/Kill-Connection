namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Идентификаторы выбранного сетевого интерфейса, сохраняемые для проверки и автоперепривязки.
/// </summary>
public sealed record AdapterIdentity
{
    public ulong Luid { get; init; }
    public Guid InterfaceGuid { get; init; }
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
}

namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Режим разрешения исходящего трафика для защищаемых приложений.
/// </summary>
public enum TrafficMode
{
    SelectedAdapter = 0,
    LoopbackOnly = 1
}

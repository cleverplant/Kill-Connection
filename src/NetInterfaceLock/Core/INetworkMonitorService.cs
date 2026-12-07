using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

public interface INetworkMonitorService : IDisposable
{
    event EventHandler? InterfacesChanged;
    void StartMonitoring();
    IReadOnlyList<NetworkInterfaceInfo> GetAdapters();
}

public interface IDefaultBrowserDetector
{
    DefaultBrowserInfo? Detect();
}

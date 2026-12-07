using System.Runtime.InteropServices;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

/// <summary>
/// Получает список сетевых адаптеров через GetAdaptersAddresses и отслеживает их подключение/отключение через NotifyIpInterfaceChange.
/// </summary>
public sealed class NetworkMonitorService : INetworkMonitorService
{
    private readonly object _sync = new();
    private IpHlpApiNative.IpInterfaceChangeCallback? _callbackDelegate;
    private IntPtr _notificationHandle;
    private System.Threading.Timer? _debounceTimer;
    private bool _disposed;

    public event EventHandler? InterfacesChanged;

    public void StartMonitoring()
    {
        lock (_sync)
        {
            if (_disposed || _notificationHandle != IntPtr.Zero)
            {
                return;
            }

            _debounceTimer = new System.Threading.Timer(_ => InterfacesChanged?.Invoke(this, EventArgs.Empty));
            _callbackDelegate = OnIpInterfaceChanged;
            var status = IpHlpApiNative.NotifyIpInterfaceChange(
                IpHlpApiNative.AF_UNSPEC,
                _callbackDelegate,
                IntPtr.Zero,
                initialNotification: false,
                out _notificationHandle);

            if (status != IpHlpApiNative.ERROR_SUCCESS)
            {
                _notificationHandle = IntPtr.Zero;
                _callbackDelegate = null;
                _debounceTimer.Dispose();
                _debounceTimer = null;
            }
        }
    }

    public IReadOnlyList<NetworkInterfaceInfo> GetAdapters()
    {
        const uint flags =
            IpHlpApiNative.GAA_FLAG_SKIP_ANYCAST |
            IpHlpApiNative.GAA_FLAG_SKIP_MULTICAST |
            IpHlpApiNative.GAA_FLAG_SKIP_DNS_SERVER;

        uint bufferSize = 32 * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = Marshal.AllocHGlobal((int)bufferSize);
            try
            {
                var result = IpHlpApiNative.GetAdaptersAddresses(
                    IpHlpApiNative.AF_UNSPEC,
                    flags,
                    IntPtr.Zero,
                    buffer,
                    ref bufferSize);

                if (result == IpHlpApiNative.ERROR_NO_DATA)
                {
                    return [];
                }

                if (result == IpHlpApiNative.ERROR_BUFFER_OVERFLOW)
                {
                    continue;
                }

                if (result != IpHlpApiNative.ERROR_SUCCESS)
                {
                    throw new InvalidOperationException($"GetAdaptersAddresses вернул ошибку Win32 {result}.");
                }

                return ParseAdapters(buffer);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        throw new InvalidOperationException("Не удалось выделить буфер достаточного размера для GetAdaptersAddresses.");
    }

    private static List<NetworkInterfaceInfo> ParseAdapters(IntPtr firstAddress)
    {
        var list = new List<NetworkInterfaceInfo>();
        var current = firstAddress;

        while (current != IntPtr.Zero)
        {
            var header = Marshal.PtrToStructure<IpHlpApiNative.IpAdapterAddressesHeader64>(current);
            var adapterName = Marshal.PtrToStringAnsi(header.AdapterName) ?? string.Empty;
            var description = Marshal.PtrToStringUni(header.Description) ?? string.Empty;
            var friendlyName = Marshal.PtrToStringUni(header.FriendlyName) ?? string.Empty;

            Guid.TryParse(adapterName, out var interfaceGuid);
            var luid = header.Luid;
            if (luid == 0 && interfaceGuid != Guid.Empty)
            {
                _ = IpHlpApiNative.ConvertInterfaceGuidToLuid(ref interfaceGuid, out luid);
            }

            var isLoopback = header.IfType == IpHlpApiNative.IF_TYPE_SOFTWARE_LOOPBACK;
            var isUp = header.OperStatus == IpHlpApiNative.IF_OPER_STATUS_UP;
            var isIpv6Enabled = (header.Flags & IpHlpApiNative.IP_ADAPTER_IPV6_ENABLED) != 0;

            list.Add(new NetworkInterfaceInfo
            {
                Luid = luid,
                InterfaceGuid = interfaceGuid,
                Name = string.IsNullOrWhiteSpace(friendlyName) ? description : friendlyName,
                Description = description,
                IsUp = isUp,
                OperationalStatusText = FormatOperStatus(header.OperStatus),
                IsIpv6Enabled = isIpv6Enabled,
                IsLoopback = isLoopback,
                InterfaceType = header.IfType
            });

            current = header.Next;
        }

        return list
            .OrderBy(a => a.IsLoopback)
            .ThenByDescending(a => a.IsUp)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string FormatOperStatus(int operStatus) => operStatus switch
    {
        IpHlpApiNative.IF_OPER_STATUS_UP => "Up",
        IpHlpApiNative.IF_OPER_STATUS_DOWN => "Down",
        IpHlpApiNative.IF_OPER_STATUS_TESTING => "Testing",
        IpHlpApiNative.IF_OPER_STATUS_DORMANT => "Dormant",
        IpHlpApiNative.IF_OPER_STATUS_NOT_PRESENT => "NotPresent",
        IpHlpApiNative.IF_OPER_STATUS_LOWER_LAYER_DOWN => "LowerLayerDown",
        _ => "Unknown"
    };

    private void OnIpInterfaceChanged(IntPtr callerContext, IntPtr row, int notificationType)
    {
        lock (_sync)
        {
            if (_disposed || _debounceTimer is null)
            {
                return;
            }

            _debounceTimer.Change(150, Timeout.Infinite);
        }
    }

    public void Dispose()
    {
        IntPtr handleToCancel;
        System.Threading.Timer? timerToDispose;

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            handleToCancel = _notificationHandle;
            _notificationHandle = IntPtr.Zero;
            timerToDispose = _debounceTimer;
            _debounceTimer = null;
        }

        if (handleToCancel != IntPtr.Zero)
        {
            _ = IpHlpApiNative.CancelMibChangeNotify2(handleToCancel);
        }

        // Обнуляем ссылку на делегат только после завершения CancelMibChangeNotify2
        _callbackDelegate = null;
        timerToDispose?.Dispose();
    }
}

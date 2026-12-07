using System.Runtime.InteropServices;

namespace NetInterfaceLock.Interop;

/// <summary>
/// P/Invoke-обёртка для IP Helper API (iphlpapi.dll): чтение адаптеров и подписка на изменения интерфейсов.
/// </summary>
internal static class IpHlpApiNative
{
    public const ushort AF_UNSPEC = 0;
    public const uint GAA_FLAG_SKIP_ANYCAST = 0x0002;
    public const uint GAA_FLAG_SKIP_MULTICAST = 0x0004;
    public const uint GAA_FLAG_SKIP_DNS_SERVER = 0x0008;

    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_BUFFER_OVERFLOW = 111;
    public const uint ERROR_NO_DATA = 232;

    public const uint IP_ADAPTER_IPV4_ENABLED = 0x00000080;
    public const uint IP_ADAPTER_IPV6_ENABLED = 0x00000100;
    public const uint IF_TYPE_SOFTWARE_LOOPBACK = 24;

    public const int IF_OPER_STATUS_UP = 1;
    public const int IF_OPER_STATUS_DOWN = 2;
    public const int IF_OPER_STATUS_TESTING = 3;
    public const int IF_OPER_STATUS_UNKNOWN = 4;
    public const int IF_OPER_STATUS_DORMANT = 5;
    public const int IF_OPER_STATUS_NOT_PRESENT = 6;
    public const int IF_OPER_STATUS_LOWER_LAYER_DOWN = 7;

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate void IpInterfaceChangeCallback(
        IntPtr callerContext,
        IntPtr row,
        int notificationType);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    public static extern uint GetAdaptersAddresses(
        uint family,
        uint flags,
        IntPtr reserved,
        IntPtr adapterAddresses,
        ref uint sizePointer);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    public static extern uint ConvertInterfaceGuidToLuid(
        ref Guid interfaceGuid,
        out ulong interfaceLuid);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    public static extern int NotifyIpInterfaceChange(
        ushort family,
        IpInterfaceChangeCallback callback,
        IntPtr callerContext,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification,
        out IntPtr notificationHandle);

    [DllImport("iphlpapi.dll", SetLastError = false)]
    public static extern int CancelMibChangeNotify2(IntPtr notificationHandle);

    /// <summary>
    /// Минимальное x64-проекционное описание IP_ADAPTER_ADDRESSES_LH до поля Luid.
    /// </summary>
    [StructLayout(LayoutKind.Explicit)]
    public struct IpAdapterAddressesHeader64
    {
        [FieldOffset(0)] public uint Length;
        [FieldOffset(4)] public uint IfIndex;
        [FieldOffset(8)] public IntPtr Next;
        [FieldOffset(16)] public IntPtr AdapterName;
        [FieldOffset(64)] public IntPtr Description;
        [FieldOffset(72)] public IntPtr FriendlyName;
        [FieldOffset(92)] public uint Flags;
        [FieldOffset(100)] public uint IfType;
        [FieldOffset(104)] public int OperStatus;
        [FieldOffset(224)] public ulong Luid;
    }
}

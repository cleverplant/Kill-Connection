using System.Runtime.InteropServices;

namespace NetInterfaceLock.Interop;

/// <summary>
/// Нативные структуры, GUID и P/Invoke-вызовы Windows Filtering Platform (fwpuclnt.dll) для x64.
/// </summary>
internal static unsafe class WfpNative
{
    public static readonly Guid MainProviderGuid = new("8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B1001");
    public static readonly Guid MainSubLayerGuid = new("8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B1002");
    public static readonly Guid SelfTestProviderGuid = new("8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B2001");
    public static readonly Guid SelfTestSubLayerGuid = new("8E3B9C10-5F4A-4B8E-9C11-2D7A4E0B2002");

    public static readonly Guid FwpmLayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FwpmLayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    public static readonly Guid FwpmConditionAleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid FwpmConditionAlePackageId = new("71bc78fa-f17c-4997-a602-6abb261f351c");
    public static readonly Guid FwpmConditionIpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    public static readonly Guid FwpmConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid FwpmConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");

    public const uint RpcCAuthnDefault = 0xFFFFFFFF;

    public const uint ErrorSuccess = 0;
    public const uint FwpEFilterNotFound = 0x80320003;
    public const uint FwpEProviderNotFound = 0x80320005;
    public const uint FwpESublayerNotFound = 0x80320007;
    public const uint FwpENotFound = 0x80320008;
    public const uint FwpEAlreadyExists = 0x80320009;
    public const uint FwpEInUse = 0x8032000A;

    public const uint FwpmSessionFlagDynamic = 0x00000001;
    public const uint FwpmProviderFlagPersistent = 0x00000001;
    public const ushort FwpmSublayerFlagPersistent = 0x0001;
    public const uint FwpmFilterFlagPersistent = 0x00000001;

    public const uint FwpActionBlock = 0x00001001;
    public const uint FwpActionPermit = 0x00001002;

    public const uint FwpConditionFlagIsLoopback = 0x00000001;

    public enum FwpDataType : uint
    {
        FwpEmpty = 0,
        FwpUint8 = 1,
        FwpUint16 = 2,
        FwpUint32 = 3,
        FwpUint64 = 4,
        FwpByteBlobType = 12,
        FwpSid = 13,
        FwpV4AddrMask = 0x100,
        FwpV6AddrMask = 0x101
    }

    public enum FwpMatchType : uint
    {
        Equal = 0,
        FlagsAllSet = 6
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_V4_ADDR_AND_MASK
    {
        public uint addr;
        public uint mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_V6_ADDR_AND_MASK
    {
        public fixed byte addr[16];
        public byte prefixLength;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWP_VALUE0
    {
        [FieldOffset(0)] public FwpDataType type;
        [FieldOffset(8)] public byte uint8;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public IntPtr ptr;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWP_CONDITION_VALUE0
    {
        [FieldOffset(0)] public FwpDataType type;
        [FieldOffset(8)] public uint uint32;
        [FieldOffset(8)] public IntPtr ptr;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public FwpMatchType matchType;
        public FWP_CONDITION_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        [MarshalAs(UnmanagedType.Bool)] public bool kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public ushort flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit, Size = 200)]
    public struct FWPM_FILTER0
    {
        [FieldOffset(0)] public Guid filterKey;
        [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(40)] public IntPtr providerKey;
        [FieldOffset(48)] public FWP_BYTE_BLOB providerData;
        [FieldOffset(64)] public Guid layerKey;
        [FieldOffset(80)] public Guid subLayerKey;
        [FieldOffset(96)] public FWP_VALUE0 weight;
        [FieldOffset(112)] public uint numFilterConditions;
        [FieldOffset(120)] public IntPtr filterCondition;
        [FieldOffset(128)] public FWPM_ACTION0 action;
        [FieldOffset(152)] public ulong rawContext;
        [FieldOffset(168)] public IntPtr reserved;
        [FieldOffset(176)] public ulong filterId;
        [FieldOffset(184)] public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderAdd0(
        IntPtr engineHandle,
        ref FWPM_PROVIDER0 provider,
        IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderDeleteByKey0(
        IntPtr engineHandle,
        ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        ref FWPM_SUBLAYER0 subLayer,
        IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerDeleteByKey0(
        IntPtr engineHandle,
        ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteById0(
        IntPtr engineHandle,
        ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumTemplate,
        out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterEnum0(
        IntPtr engineHandle,
        IntPtr enumHandle,
        uint numEntriesRequested,
        out IntPtr entries,
        out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDestroyEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmGetAppIdFromFileName0(
        string fileName,
        out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    public static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ConvertStringSidToSidW(
        string stringSid,
        out IntPtr sid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LocalFree(IntPtr hMem);
}

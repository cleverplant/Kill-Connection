using System.ComponentModel;
using System.Runtime.InteropServices;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

/// <summary>
/// Реализация управления persistent-правилами и транзакциями Windows Filtering Platform (fwpuclnt.dll).
/// </summary>
public sealed unsafe class WfpEngineService : IWfpEngineService
{
    private const string MainProviderName = "NetInterfaceLock Provider";
    private const string MainProviderDescription = "Dedicated WFP provider for NetInterfaceLock";
    private const string MainSubLayerName = "NetInterfaceLock SubLayer";
    private const string MainSubLayerDescription = "Fail-closed outbound interface lock rules";
    private const ushort MainSubLayerWeight = 0x7FFF;

    public WfpSyncResult SyncRules(ProtectionPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        var specs = WfpFilterSpecBuilder.Build(plan);
        var warnings = new List<string>();
        var appliedCount = 0;

        WithEngine(dynamicSession: false, engine =>
        {
            ExecuteInTransaction(engine, () =>
            {
                EnsureProviderAndSubLayer(
                    engine,
                    WfpNative.MainProviderGuid,
                    MainProviderName,
                    MainProviderDescription,
                    WfpNative.MainSubLayerGuid,
                    MainSubLayerName,
                    MainSubLayerDescription,
                    MainSubLayerWeight,
                    persistent: true);

                DeleteFiltersBySubLayer(engine, WfpNative.MainSubLayerGuid);

                foreach (var spec in specs)
                {
                    if (TryAddFilter(
                        engine,
                        spec,
                        WfpNative.MainProviderGuid,
                        WfpNative.MainSubLayerGuid,
                        persistent: true,
                        warnings))
                    {
                        appliedCount++;
                    }
                }
            });
        });

        return new WfpSyncResult(appliedCount, warnings);
    }

    public void DisableProtection()
    {
        WithEngine(dynamicSession: false, engine =>
        {
            ExecuteInTransaction(engine, () =>
            {
                DeleteFiltersBySubLayer(engine, WfpNative.MainSubLayerGuid);
            });
        });
    }

    public void EmergencyReset()
    {
        WithEngine(dynamicSession: false, engine =>
        {
            ExecuteInTransaction(engine, () =>
            {
                DeleteFiltersBySubLayerOrProvider(engine, WfpNative.MainSubLayerGuid, WfpNative.MainProviderGuid);
                DeleteFiltersBySubLayerOrProvider(engine, WfpNative.SelfTestSubLayerGuid, WfpNative.SelfTestProviderGuid);

                DeleteSubLayerIgnoreNotFound(engine, WfpNative.MainSubLayerGuid);
                DeleteSubLayerIgnoreNotFound(engine, WfpNative.SelfTestSubLayerGuid);

                DeleteProviderIgnoreNotFound(engine, WfpNative.MainProviderGuid);
                DeleteProviderIgnoreNotFound(engine, WfpNative.SelfTestProviderGuid);
            });
        });
    }

    public void CleanupOrphanedSelfTestFilters()
    {
        WithEngine(dynamicSession: false, engine =>
        {
            ExecuteInTransaction(engine, () =>
            {
                DeleteFiltersBySubLayerOrProvider(engine, WfpNative.SelfTestSubLayerGuid, WfpNative.SelfTestProviderGuid);
                DeleteSubLayerIgnoreNotFound(engine, WfpNative.SelfTestSubLayerGuid);
                DeleteProviderIgnoreNotFound(engine, WfpNative.SelfTestProviderGuid);
            });
        });
    }

    internal static void WithEngine(bool dynamicSession, Action<IntPtr> action)
    {
        IntPtr engineHandle;
        uint status;
        var allocs = new List<IntPtr>();

        try
        {
            var sessionPtr = IntPtr.Zero;
            if (dynamicSession)
            {
                var session = new WfpNative.FWPM_SESSION0
                {
                    flags = WfpNative.FwpmSessionFlagDynamic,
                    displayData = AllocDisplayData("NetInterfaceLock Dynamic Session", "Ephemeral session", allocs)
                };
                sessionPtr = AllocStruct(session, allocs);
            }

            status = WfpNative.FwpmEngineOpen0(
                null,
                WfpNative.RpcCAuthnDefault,
                IntPtr.Zero,
                sessionPtr,
                out engineHandle);
        }
        finally
        {
            FreeAll(allocs);
        }

        ThrowIfWfpError(status, nameof(WfpNative.FwpmEngineOpen0));

        try
        {
            action(engineHandle);
        }
        finally
        {
            _ = WfpNative.FwpmEngineClose0(engineHandle);
        }
    }

    internal static void ExecuteInTransaction(IntPtr engineHandle, Action action)
    {
        var beginStatus = WfpNative.FwpmTransactionBegin0(engineHandle, 0);
        ThrowIfWfpError(beginStatus, nameof(WfpNative.FwpmTransactionBegin0));

        try
        {
            action();
            var commitStatus = WfpNative.FwpmTransactionCommit0(engineHandle);
            ThrowIfWfpError(commitStatus, nameof(WfpNative.FwpmTransactionCommit0));
        }
        catch
        {
            _ = WfpNative.FwpmTransactionAbort0(engineHandle);
            throw;
        }
    }

    internal static void EnsureProviderAndSubLayer(
        IntPtr engineHandle,
        Guid providerGuid,
        string providerName,
        string providerDesc,
        Guid subLayerGuid,
        string subLayerName,
        string subLayerDesc,
        ushort subLayerWeight,
        bool persistent)
    {
        var allocs = new List<IntPtr>();
        try
        {
            var provider = new WfpNative.FWPM_PROVIDER0
            {
                providerKey = providerGuid,
                displayData = AllocDisplayData(providerName, providerDesc, allocs),
                flags = persistent ? WfpNative.FwpmProviderFlagPersistent : 0
            };

            var providerStatus = WfpNative.FwpmProviderAdd0(engineHandle, ref provider, IntPtr.Zero);
            if (providerStatus != WfpNative.ErrorSuccess && providerStatus != WfpNative.FwpEAlreadyExists)
            {
                ThrowIfWfpError(providerStatus, nameof(WfpNative.FwpmProviderAdd0));
            }

            var providerKeyPtr = AllocStruct(providerGuid, allocs);
            var subLayer = new WfpNative.FWPM_SUBLAYER0
            {
                subLayerKey = subLayerGuid,
                displayData = AllocDisplayData(subLayerName, subLayerDesc, allocs),
                flags = persistent ? WfpNative.FwpmSublayerFlagPersistent : (ushort)0,
                providerKey = providerKeyPtr,
                weight = subLayerWeight
            };

            var subLayerStatus = WfpNative.FwpmSubLayerAdd0(engineHandle, ref subLayer, IntPtr.Zero);
            if (subLayerStatus != WfpNative.ErrorSuccess && subLayerStatus != WfpNative.FwpEAlreadyExists)
            {
                ThrowIfWfpError(subLayerStatus, nameof(WfpNative.FwpmSubLayerAdd0));
            }
        }
        finally
        {
            FreeAll(allocs);
        }
    }

    internal static bool TryAddFilter(
        IntPtr engineHandle,
        WfpFilterSpec spec,
        Guid providerGuid,
        Guid subLayerGuid,
        bool persistent,
        ICollection<string> warnings)
    {
        var allocs = new List<IntPtr>();
        var appIdBlobs = new List<IntPtr>();
        var sidPtrs = new List<IntPtr>();

        try
        {
            var conditions = new List<WfpNative.FWPM_FILTER_CONDITION0>(3);

            if (!TryBuildTargetCondition(spec.Target, allocs, appIdBlobs, sidPtrs, out var targetCondition, out var targetWarning))
            {
                if (!string.IsNullOrWhiteSpace(targetWarning))
                {
                    warnings.Add(targetWarning);
                }

                return false;
            }

            conditions.Add(targetCondition);

            switch (spec.RuleKind)
            {
                case WfpFilterRuleKind.PermitLoopbackV4:
                    conditions.Add(BuildFlagsCondition(WfpNative.FwpConditionFlagIsLoopback));
                    conditions.Add(BuildV4AddrCondition(0x7F000000u, 0xFF000000u, allocs)); // 127.0.0.0/8 (host order)
                    break;

                case WfpFilterRuleKind.PermitLoopbackV6:
                    conditions.Add(BuildFlagsCondition(WfpNative.FwpConditionFlagIsLoopback));
                    conditions.Add(BuildV6LoopbackCondition(allocs)); // ::1/128
                    break;

                case WfpFilterRuleKind.PermitMappedLoopbackV6:
                    conditions.Add(BuildV6MappedLoopbackCondition(allocs)); // ::ffff:127.0.0.0/104
                    break;

                case WfpFilterRuleKind.PermitAllowedAdapter:
                    if (spec.AllowedAdapterLuid is not > 0)
                    {
                        return false;
                    }

                    conditions.Add(BuildLocalInterfaceCondition(spec.AllowedAdapterLuid.Value, allocs));
                    break;

                case WfpFilterRuleKind.BlockAllOutbound:
                    break;
            }

            var conditionArrayPtr = AllocConditionArray(conditions, allocs);
            var providerKeyPtr = AllocStruct(providerGuid, allocs);

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = AllocDisplayData(spec.Name, "Managed by NetInterfaceLock", allocs),
                flags = persistent ? WfpNative.FwpmFilterFlagPersistent : 0,
                providerKey = providerKeyPtr,
                layerKey = spec.Layer == WfpLayerKind.AuthConnectV4
                    ? WfpNative.FwpmLayerAleAuthConnectV4
                    : WfpNative.FwpmLayerAleAuthConnectV6,
                subLayerKey = subLayerGuid,
                weight = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FwpDataType.FwpUint8,
                    uint8 = spec.Weight
                },
                numFilterConditions = (uint)conditions.Count,
                filterCondition = conditionArrayPtr,
                action = new WfpNative.FWPM_ACTION0
                {
                    type = spec.Action == WfpRuleAction.Permit
                        ? WfpNative.FwpActionPermit
                        : WfpNative.FwpActionBlock
                }
            };

            var addStatus = WfpNative.FwpmFilterAdd0(engineHandle, ref filter, IntPtr.Zero, out _);
            ThrowIfWfpError(addStatus, $"{nameof(WfpNative.FwpmFilterAdd0)} ({spec.Name})");
            return true;
        }
        finally
        {
            foreach (var blob in appIdBlobs)
            {
                var p = blob;
                WfpNative.FwpmFreeMemory0(ref p);
            }

            foreach (var sid in sidPtrs)
            {
                _ = WfpNative.LocalFree(sid);
            }

            FreeAll(allocs);
        }
    }

    internal static int CountFiltersInSubLayer(IntPtr engineHandle, Guid subLayerKey)
    {
        var count = 0;
        EnumerateAllFilters(engineHandle, filter =>
        {
            if (filter.subLayerKey == subLayerKey)
            {
                count++;
            }
        });
        return count;
    }

    internal static void DeleteFiltersBySubLayer(IntPtr engineHandle, Guid subLayerKey)
    {
        var ids = new List<ulong>();
        EnumerateAllFilters(engineHandle, filter =>
        {
            if (filter.subLayerKey == subLayerKey)
            {
                ids.Add(filter.filterId);
            }
        });

        DeleteFilterIds(engineHandle, ids);
    }

    private static void DeleteFiltersBySubLayerOrProvider(IntPtr engineHandle, Guid subLayerKey, Guid providerKey)
    {
        var ids = new List<ulong>();
        EnumerateAllFilters(engineHandle, filter =>
        {
            var matchesProvider = filter.providerKey != IntPtr.Zero &&
                Marshal.PtrToStructure<Guid>(filter.providerKey) == providerKey;

            if (filter.subLayerKey == subLayerKey || matchesProvider)
            {
                ids.Add(filter.filterId);
            }
        });

        DeleteFilterIds(engineHandle, ids);
    }

    private static void DeleteFilterIds(IntPtr engineHandle, IReadOnlyList<ulong> ids)
    {
        foreach (var id in ids)
        {
            var status = WfpNative.FwpmFilterDeleteById0(engineHandle, id);
            if (status != WfpNative.ErrorSuccess &&
                status != WfpNative.FwpEFilterNotFound &&
                status != WfpNative.FwpENotFound)
            {
                ThrowIfWfpError(status, nameof(WfpNative.FwpmFilterDeleteById0));
            }
        }
    }

    private static void EnumerateAllFilters(IntPtr engineHandle, Action<WfpNative.FWPM_FILTER0> visitor)
    {
        var createStatus = WfpNative.FwpmFilterCreateEnumHandle0(engineHandle, IntPtr.Zero, out var enumHandle);
        ThrowIfWfpError(createStatus, nameof(WfpNative.FwpmFilterCreateEnumHandle0));

        try
        {
            const uint batchSize = 256;
            while (true)
            {
                var enumStatus = WfpNative.FwpmFilterEnum0(
                    engineHandle,
                    enumHandle,
                    batchSize,
                    out var entries,
                    out var returned);

                ThrowIfWfpError(enumStatus, nameof(WfpNative.FwpmFilterEnum0));

                if (returned == 0 || entries == IntPtr.Zero)
                {
                    if (entries != IntPtr.Zero)
                    {
                        WfpNative.FwpmFreeMemory0(ref entries);
                    }

                    break;
                }

                try
                {
                    for (var i = 0; i < returned; i++)
                    {
                        var filterPtr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                        if (filterPtr == IntPtr.Zero)
                        {
                            continue;
                        }

                        var filter = Marshal.PtrToStructure<WfpNative.FWPM_FILTER0>(filterPtr);
                        visitor(filter);
                    }
                }
                finally
                {
                    WfpNative.FwpmFreeMemory0(ref entries);
                }

                if (returned < batchSize)
                {
                    break;
                }
            }
        }
        finally
        {
            _ = WfpNative.FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle);
        }
    }

    private static void DeleteSubLayerIgnoreNotFound(IntPtr engineHandle, Guid key)
    {
        var status = WfpNative.FwpmSubLayerDeleteByKey0(engineHandle, ref key);
        if (status != WfpNative.ErrorSuccess &&
            status != WfpNative.FwpESublayerNotFound &&
            status != WfpNative.FwpENotFound)
        {
            ThrowIfWfpError(status, nameof(WfpNative.FwpmSubLayerDeleteByKey0));
        }
    }

    private static void DeleteProviderIgnoreNotFound(IntPtr engineHandle, Guid key)
    {
        var status = WfpNative.FwpmProviderDeleteByKey0(engineHandle, ref key);
        if (status != WfpNative.ErrorSuccess &&
            status != WfpNative.FwpEProviderNotFound &&
            status != WfpNative.FwpENotFound)
        {
            ThrowIfWfpError(status, nameof(WfpNative.FwpmProviderDeleteByKey0));
        }
    }

    private static bool TryBuildTargetCondition(
        WfpTargetSpec target,
        ICollection<IntPtr> allocs,
        ICollection<IntPtr> appIdBlobs,
        ICollection<IntPtr> sidPtrs,
        out WfpNative.FWPM_FILTER_CONDITION0 condition,
        out string? warning)
    {
        warning = null;

        if (target.Kind == WfpTargetKind.ExecutableAppId)
        {
            if (!File.Exists(target.Value))
            {
                warning = $"Файл не найден, правило пропущено: {target.Value}";
                condition = default;
                return false;
            }

            var status = WfpNative.FwpmGetAppIdFromFileName0(target.Value, out var appIdPtr);
            if (status != WfpNative.ErrorSuccess || appIdPtr == IntPtr.Zero)
            {
                warning = $"Не удалось получить AppId (0x{status:X8}) для {target.Value}";
                condition = default;
                return false;
            }

            appIdBlobs.Add(appIdPtr);
            condition = new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FwpmConditionAleAppId,
                matchType = WfpNative.FwpMatchType.Equal,
                conditionValue = new WfpNative.FWP_CONDITION_VALUE0
                {
                    type = WfpNative.FwpDataType.FwpByteBlobType,
                    ptr = appIdPtr
                }
            };
            return true;
        }

        if (!WfpNative.ConvertStringSidToSidW(target.Value, out var sidPtr) || sidPtr == IntPtr.Zero)
        {
            warning = $"Некорректный AppContainer SID ({target.Value}): Win32 {Marshal.GetLastWin32Error()}";
            condition = default;
            return false;
        }

        sidPtrs.Add(sidPtr);
        condition = new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FwpmConditionAlePackageId,
            matchType = WfpNative.FwpMatchType.Equal,
            conditionValue = new WfpNative.FWP_CONDITION_VALUE0
            {
                type = WfpNative.FwpDataType.FwpSid,
                ptr = sidPtr
            }
        };
        return true;
    }

    private static WfpNative.FWPM_FILTER_CONDITION0 BuildFlagsCondition(uint flagBits) => new()
    {
        fieldKey = WfpNative.FwpmConditionFlags,
        matchType = WfpNative.FwpMatchType.FlagsAllSet,
        conditionValue = new WfpNative.FWP_CONDITION_VALUE0
        {
            type = WfpNative.FwpDataType.FwpUint32,
            uint32 = flagBits
        }
    };

    private static WfpNative.FWPM_FILTER_CONDITION0 BuildLocalInterfaceCondition(ulong luid, ICollection<IntPtr> allocs)
    {
        var luidPtr = AllocStruct(luid, allocs);
        return new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FwpmConditionIpLocalInterface,
            matchType = WfpNative.FwpMatchType.Equal,
            conditionValue = new WfpNative.FWP_CONDITION_VALUE0
            {
                type = WfpNative.FwpDataType.FwpUint64,
                ptr = luidPtr
            }
        };
    }

    private static WfpNative.FWPM_FILTER_CONDITION0 BuildV4AddrCondition(uint addrHostOrder, uint maskHostOrder, ICollection<IntPtr> allocs)
    {
        var addrMask = new WfpNative.FWP_V4_ADDR_AND_MASK
        {
            addr = addrHostOrder,
            mask = maskHostOrder
        };
        var ptr = AllocStruct(addrMask, allocs);
        return new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FwpmConditionIpRemoteAddress,
            matchType = WfpNative.FwpMatchType.Equal,
            conditionValue = new WfpNative.FWP_CONDITION_VALUE0
            {
                type = WfpNative.FwpDataType.FwpV4AddrMask,
                ptr = ptr
            }
        };
    }

    private static WfpNative.FWPM_FILTER_CONDITION0 BuildV6LoopbackCondition(ICollection<IntPtr> allocs)
    {
        var v6 = new WfpNative.FWP_V6_ADDR_AND_MASK { prefixLength = 128 };
        v6.addr[15] = 0x01; // ::1

        var ptr = AllocStruct(v6, allocs);
        return new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FwpmConditionIpRemoteAddress,
            matchType = WfpNative.FwpMatchType.Equal,
            conditionValue = new WfpNative.FWP_CONDITION_VALUE0
            {
                type = WfpNative.FwpDataType.FwpV6AddrMask,
                ptr = ptr
            }
        };
    }

    private static WfpNative.FWPM_FILTER_CONDITION0 BuildV6MappedLoopbackCondition(ICollection<IntPtr> allocs)
    {
        var v6 = new WfpNative.FWP_V6_ADDR_AND_MASK { prefixLength = 104 };
        v6.addr[10] = 0xFF;
        v6.addr[11] = 0xFF;
        v6.addr[12] = 0x7F; // ::ffff:127.0.0.0/104

        var ptr = AllocStruct(v6, allocs);
        return new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FwpmConditionIpRemoteAddress,
            matchType = WfpNative.FwpMatchType.Equal,
            conditionValue = new WfpNative.FWP_CONDITION_VALUE0
            {
                type = WfpNative.FwpDataType.FwpV6AddrMask,
                ptr = ptr
            }
        };
    }

    private static WfpNative.FWPM_DISPLAY_DATA0 AllocDisplayData(string name, string description, ICollection<IntPtr> allocs)
    {
        var namePtr = Marshal.StringToHGlobalUni(name);
        allocs.Add(namePtr);
        var descPtr = Marshal.StringToHGlobalUni(description);
        allocs.Add(descPtr);
        return new WfpNative.FWPM_DISPLAY_DATA0
        {
            name = namePtr,
            description = descPtr
        };
    }

    private static IntPtr AllocStruct<T>(T value, ICollection<IntPtr> allocs) where T : struct
    {
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(value, ptr, fDeleteOld: false);
        allocs.Add(ptr);
        return ptr;
    }

    private static IntPtr AllocConditionArray(IReadOnlyList<WfpNative.FWPM_FILTER_CONDITION0> conditions, ICollection<IntPtr> allocs)
    {
        var elemSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        var basePtr = Marshal.AllocHGlobal(elemSize * conditions.Count);
        allocs.Add(basePtr);

        for (var i = 0; i < conditions.Count; i++)
        {
            Marshal.StructureToPtr(conditions[i], IntPtr.Add(basePtr, i * elemSize), fDeleteOld: false);
        }

        return basePtr;
    }

    private static void FreeAll(IEnumerable<IntPtr> allocs)
    {
        foreach (var ptr in allocs)
        {
            if (ptr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
    }

    private static void ThrowIfWfpError(uint status, string operation)
    {
        if (status == WfpNative.ErrorSuccess)
        {
            return;
        }

        var message = new Win32Exception(unchecked((int)status)).Message;
        throw new InvalidOperationException($"Ошибка WFP в {operation}: 0x{status:X8} ({message}).");
    }
}

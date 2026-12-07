using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

public enum WfpLayerKind
{
    AuthConnectV4 = 0,
    AuthConnectV6 = 1
}

public enum WfpRuleAction
{
    Permit = 0,
    Block = 1
}

public enum WfpTargetKind
{
    ExecutableAppId = 0,
    AppContainerSid = 1
}

public enum WfpFilterRuleKind
{
    PermitLoopbackV4 = 0,
    PermitLoopbackV6 = 1,
    PermitMappedLoopbackV6 = 2,
    PermitAllowedAdapter = 3,
    BlockAllOutbound = 4
}

public sealed record WfpTargetSpec(WfpTargetKind Kind, string Value);

public sealed record WfpFilterSpec
{
    public required string Name { get; init; }
    public required WfpLayerKind Layer { get; init; }
    public required WfpRuleAction Action { get; init; }
    public required WfpFilterRuleKind RuleKind { get; init; }
    public required byte Weight { get; init; }
    public required WfpTargetSpec Target { get; init; }
    public ulong? AllowedAdapterLuid { get; init; }
}

/// <summary>
/// Чистый детерминированный построитель спецификаций WFP-фильтров без вызова API ядра.
/// </summary>
public static class WfpFilterSpecBuilder
{
    public const byte WeightLoopback = 15;
    public const byte WeightAllowedAdapter = 10;
    public const byte WeightBlockAll = 1;

    public static IReadOnlyList<WfpFilterSpec> Build(ProtectionPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        if (!plan.ProtectionEnabled)
        {
            return [];
        }

        var targets = CollectDistinctTargets(plan);
        if (targets.Count == 0)
        {
            return [];
        }

        var allowAdapterV4 =
            plan.TrafficMode == TrafficMode.SelectedAdapter &&
            plan.AllowedAdapterLuid is > 0;

        var allowAdapterV6 = allowAdapterV4 && !plan.BlockExternalIpv6;
        var specs = new List<WfpFilterSpec>(targets.Count * 7);

        foreach (var target in targets)
        {
            var shortLabel = GetTargetLabel(target);

            // IPv4: Loopback (127.0.0.0/8 + IS_LOOPBACK) -> Permit, [Allowed LUID] -> Permit, All -> Block
            specs.Add(new WfpFilterSpec
            {
                Name = $"NIL_V4_PermitLoopback_{shortLabel}",
                Layer = WfpLayerKind.AuthConnectV4,
                Action = WfpRuleAction.Permit,
                RuleKind = WfpFilterRuleKind.PermitLoopbackV4,
                Weight = WeightLoopback,
                Target = target
            });

            if (allowAdapterV4)
            {
                specs.Add(new WfpFilterSpec
                {
                    Name = $"NIL_V4_PermitAdapter_{shortLabel}",
                    Layer = WfpLayerKind.AuthConnectV4,
                    Action = WfpRuleAction.Permit,
                    RuleKind = WfpFilterRuleKind.PermitAllowedAdapter,
                    Weight = WeightAllowedAdapter,
                    Target = target,
                    AllowedAdapterLuid = plan.AllowedAdapterLuid
                });
            }

            specs.Add(new WfpFilterSpec
            {
                Name = $"NIL_V4_BlockAll_{shortLabel}",
                Layer = WfpLayerKind.AuthConnectV4,
                Action = WfpRuleAction.Block,
                RuleKind = WfpFilterRuleKind.BlockAllOutbound,
                Weight = WeightBlockAll,
                Target = target
            });

            // IPv6: ::1/128 (IS_LOOPBACK) + ::ffff:127.0.0.0/104 (Electron/Node dual-stack) -> Permit, [Allowed LUID] -> Permit, All -> Block
            specs.Add(new WfpFilterSpec
            {
                Name = $"NIL_V6_PermitLoopback_{shortLabel}",
                Layer = WfpLayerKind.AuthConnectV6,
                Action = WfpRuleAction.Permit,
                RuleKind = WfpFilterRuleKind.PermitLoopbackV6,
                Weight = WeightLoopback,
                Target = target
            });

            specs.Add(new WfpFilterSpec
            {
                Name = $"NIL_V6_PermitMappedLoopback_{shortLabel}",
                Layer = WfpLayerKind.AuthConnectV6,
                Action = WfpRuleAction.Permit,
                RuleKind = WfpFilterRuleKind.PermitMappedLoopbackV6,
                Weight = WeightLoopback,
                Target = target
            });

            if (allowAdapterV6)
            {
                specs.Add(new WfpFilterSpec
                {
                    Name = $"NIL_V6_PermitAdapter_{shortLabel}",
                    Layer = WfpLayerKind.AuthConnectV6,
                    Action = WfpRuleAction.Permit,
                    RuleKind = WfpFilterRuleKind.PermitAllowedAdapter,
                    Weight = WeightAllowedAdapter,
                    Target = target,
                    AllowedAdapterLuid = plan.AllowedAdapterLuid
                });
            }

            specs.Add(new WfpFilterSpec
            {
                Name = $"NIL_V6_BlockAll_{shortLabel}",
                Layer = WfpLayerKind.AuthConnectV6,
                Action = WfpRuleAction.Block,
                RuleKind = WfpFilterRuleKind.BlockAllOutbound,
                Weight = WeightBlockAll,
                Target = target
            });
        }

        return specs;
    }

    private static List<WfpTargetSpec> CollectDistinctTargets(ProtectionPlan plan)
    {
        var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var targets = new List<WfpTargetSpec>();

        foreach (var rawSid in plan.AppContainerSids)
        {
            if (string.IsNullOrWhiteSpace(rawSid))
            {
                continue;
            }

            var sid = rawSid.Trim();
            if (seenSids.Add(sid))
            {
                targets.Add(new WfpTargetSpec(WfpTargetKind.AppContainerSid, sid));
            }
        }

        foreach (var rawPath in plan.ExecutablePaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            string normalized;
            try
            {
                normalized = Path.GetFullPath(rawPath.Trim());
            }
            catch
            {
                normalized = rawPath.Trim();
            }

            if (seenApps.Add(normalized))
            {
                targets.Add(new WfpTargetSpec(WfpTargetKind.ExecutableAppId, normalized));
            }
        }

        return targets;
    }

    private static string GetTargetLabel(WfpTargetSpec target) => target.Kind switch
    {
        WfpTargetKind.ExecutableAppId => Path.GetFileName(target.Value),
        WfpTargetKind.AppContainerSid => target.Value,
        _ => "target"
    };
}

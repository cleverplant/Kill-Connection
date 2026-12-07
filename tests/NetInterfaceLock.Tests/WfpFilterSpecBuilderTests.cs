using System.Runtime.InteropServices;
using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;
using Xunit;

namespace NetInterfaceLock.Tests;

public sealed class WfpFilterSpecBuilderTests
{
    [Fact]
    public void Build_WhenProtectionDisabled_ReturnsEmpty()
    {
        var plan = new ProtectionPlan
        {
            ProtectionEnabled = false,
            TrafficMode = TrafficMode.SelectedAdapter,
            AllowedAdapterLuid = 12345,
            ExecutablePaths = [@"C:\Apps\demo.exe"]
        };

        var specs = WfpFilterSpecBuilder.Build(plan);

        Assert.Empty(specs);
    }

    [Fact]
    public void Build_SelectedAdapterWithIpv6Allowed_CreatesSevenRulesWithCorrectWeights()
    {
        var plan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.SelectedAdapter,
            AllowedAdapterLuid = 998877,
            BlockExternalIpv6 = false,
            ExecutablePaths = [@"C:\Apps\demo.exe"]
        };

        var specs = WfpFilterSpecBuilder.Build(plan);

        Assert.Equal(7, specs.Count);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV4 && s.RuleKind == WfpFilterRuleKind.PermitLoopbackV4 && s.Weight == 15);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV4 && s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter && s.Weight == 10 && s.AllowedAdapterLuid == 998877UL);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV4 && s.RuleKind == WfpFilterRuleKind.BlockAllOutbound && s.Weight == 1);

        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.PermitLoopbackV6 && s.Weight == 15);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.PermitMappedLoopbackV6 && s.Weight == 15);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter && s.Weight == 10 && s.AllowedAdapterLuid == 998877UL);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.BlockAllOutbound && s.Weight == 1);
    }

    [Fact]
    public void Build_BlockExternalIpv6_OmitsAdapterPermitOnV6Only()
    {
        var plan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.SelectedAdapter,
            AllowedAdapterLuid = 998877,
            BlockExternalIpv6 = true,
            ExecutablePaths = [@"C:\Apps\electron.exe"]
        };

        var specs = WfpFilterSpecBuilder.Build(plan);

        Assert.Equal(6, specs.Count);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV4 && s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter);
        Assert.DoesNotContain(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter);
        Assert.Contains(specs, s => s.Layer == WfpLayerKind.AuthConnectV6 && s.RuleKind == WfpFilterRuleKind.PermitMappedLoopbackV6);
    }

    [Fact]
    public void Build_LoopbackOnlyOrMissingAdapter_OmitsAdapterPermitEverywhereFailClosed()
    {
        var loopbackPlan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.LoopbackOnly,
            AllowedAdapterLuid = 998877,
            ExecutablePaths = [@"C:\Apps\local.exe"]
        };
        var missingAdapterPlan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.SelectedAdapter,
            AllowedAdapterLuid = null,
            ExecutablePaths = [@"C:\Apps\local.exe"]
        };

        var loopbackSpecs = WfpFilterSpecBuilder.Build(loopbackPlan);
        var missingSpecs = WfpFilterSpecBuilder.Build(missingAdapterPlan);

        Assert.Equal(5, loopbackSpecs.Count);
        Assert.DoesNotContain(loopbackSpecs, s => s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter);

        Assert.Equal(5, missingSpecs.Count);
        Assert.DoesNotContain(missingSpecs, s => s.RuleKind == WfpFilterRuleKind.PermitAllowedAdapter);
    }

    [Fact]
    public void Build_DeduplicatesTargetsAndIncludesAppContainerSids()
    {
        var plan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.LoopbackOnly,
            AppContainerSids = ["S-1-15-2-1", "s-1-15-2-1"],
            ExecutablePaths = [@"C:\Apps\a.exe", @"c:\apps\A.EXE"]
        };

        var specs = WfpFilterSpecBuilder.Build(plan);

        Assert.Equal(10, specs.Count); // 2 уникальные цели * 5 правил
        Assert.Equal(5, specs.Count(s => s.Target.Kind == WfpTargetKind.AppContainerSid));
        Assert.Equal(5, specs.Count(s => s.Target.Kind == WfpTargetKind.ExecutableAppId));
    }

    [Fact]
    public void NativeStructLayouts_MatchWin64AbiSizesAndOffsets()
    {
        Assert.Equal(16, Marshal.SizeOf<WfpNative.FWP_BYTE_BLOB>());
        Assert.Equal(8, Marshal.SizeOf<WfpNative.FWP_V4_ADDR_AND_MASK>());
        Assert.Equal(17, Marshal.SizeOf<WfpNative.FWP_V6_ADDR_AND_MASK>());
        Assert.Equal(16, Marshal.SizeOf<WfpNative.FWP_VALUE0>());
        Assert.Equal(16, Marshal.SizeOf<WfpNative.FWP_CONDITION_VALUE0>());
        Assert.Equal(40, Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>());
        Assert.Equal(20, Marshal.SizeOf<WfpNative.FWPM_ACTION0>());
        Assert.Equal(72, Marshal.SizeOf<WfpNative.FWPM_SESSION0>());
        Assert.Equal(64, Marshal.SizeOf<WfpNative.FWPM_PROVIDER0>());
        Assert.Equal(72, Marshal.SizeOf<WfpNative.FWPM_SUBLAYER0>());
        Assert.Equal(200, Marshal.SizeOf<WfpNative.FWPM_FILTER0>());
        Assert.Equal(224, (int)Marshal.OffsetOf<IpHlpApiNative.IpAdapterAddressesHeader64>(nameof(IpHlpApiNative.IpAdapterAddressesHeader64.Luid)));
    }
}

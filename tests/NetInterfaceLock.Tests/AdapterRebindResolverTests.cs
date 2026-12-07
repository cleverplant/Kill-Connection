using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using Xunit;

namespace NetInterfaceLock.Tests;

public sealed class AdapterRebindResolverTests
{
    private static NetworkInterfaceInfo MakeAdapter(
        ulong luid,
        Guid guid,
        string name,
        string description,
        bool isUp = true,
        bool isLoopback = false) => new()
        {
            Luid = luid,
            InterfaceGuid = guid,
            Name = name,
            Description = description,
            IsUp = isUp,
            OperationalStatusText = isUp ? "Up" : "Down",
            IsIpv6Enabled = true,
            IsLoopback = isLoopback
        };

    [Fact]
    public void Resolve_MatchesExactLuid_EvenWhenAutoRebindDisabled()
    {
        var guid = Guid.NewGuid();
        var saved = new AdapterIdentity { Luid = 1001, InterfaceGuid = guid, Name = "Ethernet", Description = "Intel" };
        var current = new[] { MakeAdapter(1001, guid, "Ethernet", "Intel") };

        var result = AdapterRebindResolver.Resolve(saved, current, autoRebind: false, allowNameDescriptionRebind: false);

        Assert.True(result.IsFound);
        Assert.False(result.WasRebound);
        Assert.Equal(AdapterRebindKind.ExactLuid, result.MatchKind);
        Assert.Equal(1001UL, result.Adapter!.Luid);
    }

    [Fact]
    public void Resolve_WhenLuidChanged_RebindsByInterfaceGuid()
    {
        var guid = Guid.NewGuid();
        var saved = new AdapterIdentity { Luid = 1001, InterfaceGuid = guid, Name = "VPN", Description = "WireGuard" };
        var current = new[] { MakeAdapter(2002, guid, "VPN 2", "WireGuard Tunnel") };

        var result = AdapterRebindResolver.Resolve(saved, current, autoRebind: true, allowNameDescriptionRebind: false);

        Assert.True(result.IsFound);
        Assert.True(result.WasRebound);
        Assert.Equal(AdapterRebindKind.ByInterfaceGuid, result.MatchKind);
        Assert.Equal(2002UL, result.Adapter!.Luid);
    }

    [Fact]
    public void Resolve_WhenLuidAndGuidChanged_RebindsByUniqueNameAndDescription()
    {
        var saved = new AdapterIdentity
        {
            Luid = 1001,
            InterfaceGuid = Guid.NewGuid(),
            Name = "USB Modem",
            Description = "RNDIS Device"
        };
        var current = new[]
        {
            MakeAdapter(3003, Guid.NewGuid(), "USB Modem", "RNDIS Device"),
            MakeAdapter(4004, Guid.NewGuid(), "Wi-Fi", "Intel Wi-Fi 6")
        };

        var result = AdapterRebindResolver.Resolve(saved, current, autoRebind: true, allowNameDescriptionRebind: true);

        Assert.True(result.IsFound);
        Assert.True(result.WasRebound);
        Assert.Equal(AdapterRebindKind.ByNameAndDescription, result.MatchKind);
        Assert.Equal(3003UL, result.Adapter!.Luid);
    }

    [Fact]
    public void Resolve_WhenMultipleAdaptersShareNameAndDescription_ReturnsNotFoundFailClosed()
    {
        var saved = new AdapterIdentity
        {
            Luid = 1001,
            InterfaceGuid = Guid.NewGuid(),
            Name = "USB Modem",
            Description = "RNDIS Device"
        };
        var current = new[]
        {
            MakeAdapter(3003, Guid.NewGuid(), "USB Modem", "RNDIS Device"),
            MakeAdapter(3004, Guid.NewGuid(), "USB Modem", "RNDIS Device")
        };

        var result = AdapterRebindResolver.Resolve(saved, current, autoRebind: true, allowNameDescriptionRebind: true);

        Assert.False(result.IsFound);
        Assert.Equal(AdapterRebindKind.None, result.MatchKind);
    }

    [Fact]
    public void Resolve_IgnoresLoopbackAdapters()
    {
        var guid = Guid.NewGuid();
        var saved = new AdapterIdentity { Luid = 99, InterfaceGuid = guid, Name = "Loopback", Description = "Loopback" };
        var current = new[] { MakeAdapter(99, guid, "Loopback", "Loopback", isLoopback: true) };

        var result = AdapterRebindResolver.Resolve(saved, current, autoRebind: true, allowNameDescriptionRebind: true);

        Assert.False(result.IsFound);
    }
}

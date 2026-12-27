using System.Net;
using Veil.Client;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class RoutePlannerTests
{
    private static ClientOptions Options(string mode) => new()
    {
        Server = new("ws://localhost"), Local = "127.0.0.1:0", Remote = "127.0.0.1:22", Site = "office",
        Mode = RoutePlanner.Parse(mode), E2eToken = "test", QuicIpv6 = true,
        QuicAddresses = ["127.0.0.1", "127.0.0.1"], QuicStun = "127.0.0.1:3478", ProbeIntervalSeconds = 15
    };

    [Fact]
    public void FailedProbeAdvancesOnlyNewConnections()
    {
        var plan = new RoutePlanner(Options("auto"));
        Assert.False(plan.TryDirect(TimeSpan.Zero));
        Assert.Equal("ipv6", plan.Current);
        plan.Record("ipv6", false);
        Assert.Equal("127.0.0.1", plan.Current);
        plan.Record("127.0.0.1", true);
        Assert.True(plan.TryDirect(TimeSpan.Zero));
        plan.Record("ipv6", false);
        Assert.True(plan.Warm);
        plan.Record("127.0.0.1", false);
        Assert.Equal("stun", plan.Current);
    }

    [Fact]
    public void CheckPreferenceAndScope()
    {
        var plan = new RoutePlanner(Options("prefer-relay"));
        Assert.False(plan.TryDirect(TimeSpan.Zero));
        Assert.True(plan.TryDirect(TimeSpan.FromSeconds(1)));
        Assert.False(new RoutePlanner(Options("relay-only")).Background);
        Assert.Throws<ArgumentException>(() => RoutePlanner.Parse("direct"));
        foreach (var ip in new[] { "::1", "::ffff:127.0.0.1", "fe80::1", "fc00::1", "2001:db8::1" })
            Assert.False(DirectIpv6.Public(IPAddress.Parse(ip)));
        Assert.True(DirectIpv6.Public(IPAddress.Parse("2606:4700::1")));
    }
}

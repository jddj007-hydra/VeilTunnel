using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class VeilNetTests
{
    internal static VeilNetOptions Config() => new()
    {
        Address = "10.88.0.1", Peer = "10.88.0.2",
        LocalSubnets = ["192.168.1.0/24"], RemoteSubnets = ["192.168.2.0/24"]
    };

    [Fact]
    public void NetworkRequiresExactAuthorizationAndInversePlan()
    {
        const string network = "net://office";
        Assert.False(TargetMatcher.IsAllowed(network, ["*", "net://*", "net://home"], true));
        Assert.True(TargetMatcher.IsAllowed(network, [network], false));
        Assert.False(TargetMatcher.IsAllowed("net://office:22", ["*"], true));
        var cfg = Config();
        var local = new VeilNetPlan(cfg);
        (cfg.Address, cfg.Peer) = (cfg.Peer, cfg.Address);
        (cfg.LocalSubnets, cfg.RemoteSubnets) = (cfg.RemoteSubnets, cfg.LocalSubnets);
        Assert.Equal(local.Expected, new VeilNetPlan(cfg).Contract);
        cfg.Mtu--;
        Assert.NotEqual(local.Expected, new VeilNetPlan(cfg).Contract);
        Assert.False(local.Allows(Convert.FromHexString("450000140000000040010000c0a80302c0a80102"), true));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("192.168.1.128/25")]
    [InlineData("192.168.1.0/23")]
    [InlineData("192.168.5.8/16")]
    [InlineData("10.88.0.0/24")]
    [InlineData("8.8.8.8/32")]
    [InlineData("172.16.0.0/11")]
    public void RejectUnsafeRoutes(string route)
    {
        var o = Config();
        o.RemoteSubnets = [route];
        Assert.Throws<ArgumentException>(() => new VeilNetPlan(o));
    }

    [Theory]
    [InlineData("eth 0")]
    [InlineData("a/b")]
    [InlineData("-x")]
    [InlineData("abcdefghijklmnop")]
    public void RejectInvalidName(string name) =>
        Assert.Throws<ArgumentException>(() => InterfaceCommand.CheckName(name));

    [Fact]
    public void CheckPacketSourceDestinationHeaderAndMtu()
    {
        var plan = new VeilNetPlan(Config());
        byte[] packet = Convert.FromHexString("450000140000000040010000c0a80102c0a80203");
        Assert.True(plan.Allows(packet, false));
        Assert.False(plan.Allows(packet, true));
        packet[14] = 5;
        Assert.False(plan.Allows(packet, false));
        packet[14] = 1;
        packet[18] = 1;
        Assert.False(plan.Allows(packet, false));
        packet[18] = 2;
        packet[0] = 0x46;
        Assert.False(plan.Allows(packet, false));
        packet[0] = 0x45;
        Assert.False(plan.Allows(packet.AsSpan(0, 19), false));
        Array.Resize(ref packet, 1121);
        Assert.False(plan.Allows(packet, false));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 1121);
        Assert.False(plan.Allows(packet, false));
    }

    [Fact]
    public async Task NativeDatagramsPreservePacketBoundaries()
    {
        if (Environment.GetEnvironmentVariable("VEIL_REQUIRE_DGRAM") != "1" && !QuicDatagramLink.Available) return;
        Assert.True(QuicDatagramLink.Available);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        var ip = System.Net.IPAddress.Loopback;
        var ticket = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        await using var server = new QuicDatagramLink(true, new(ip, 0));
        var (port, pin) = await server.ListenAsync(ticket, ct);
        await using var client = new QuicDatagramLink(false, new(ip, port));
        await Task.WhenAll(server.ConfirmAsync(null, null, ct), client.ConfirmAsync(ticket, pin, ct));
        using var abort = ct.Register(() => { server.Abort(); client.Abort(); });
        foreach (int length in new[] { 20, 1120, 1150 })
        {
            var data = System.Security.Cryptography.RandomNumberGenerator.GetBytes(length);
            await client.SendAsync(data, true, ct);
            var packet = new byte[length];
            Assert.Equal(length, (await server.ReceiveAsync(packet, ct)).Count);
            Assert.Equal(data, packet);
            await server.SendAsync(packet, true, ct);
            Assert.Equal(length, (await client.ReceiveAsync(packet, ct)).Count);
            Assert.Equal(data, packet);
        }
        await Assert.ThrowsAsync<IOException>(() => client.SendAsync(new byte[1151], true, ct).AsTask());
    }

    [Fact]
    public async Task WindowsDriverLifecycleWhenRequested()
    {
        if (Environment.GetEnvironmentVariable("VEIL_TEST_WINTUN") != "1") return;
        var cfg = Config();
        cfg.Interface = "veilci9";
        cfg.LocalSubnets = cfg.RemoteSubnets = [];
        var plan = new VeilNetPlan(cfg);
        using (var dev = await plan.OpenAsync(default))
        {
            await Assert.ThrowsAsync<IOException>(() => plan.OpenAsync(default));
            using var stop = new CancellationTokenSource(500);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.Run(() =>
            {
                var data = new byte[65535];
                while (true) dev.Read(data, stop.Token);
            }));
        }
    }
}

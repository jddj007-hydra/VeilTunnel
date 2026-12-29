using Veil.Client.Core;
using Veil.Server.Relay;
using System.Net;
using System.Net.Sockets;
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

    [Fact]
    public void MeshAllowsSharedLocalLanButNotConflictingDestinations()
    {
        var a = Config();
        var b = Config();
        b.Interface = "veil1";
        b.Address = "10.88.1.1";
        b.Peer = "10.88.1.2";
        b.RemoteSubnets = ["192.168.3.0/24"];
        VeilNetPlan.ValidateGroup([a, b]);
        b.RemoteSubnets = ["192.168.2.0/25"];
        Assert.Throws<ArgumentException>(() => VeilNetPlan.ValidateGroup([a, b]));
        b.RemoteSubnets = [];
        b.Interface = "VEIL0";
        Assert.Throws<ArgumentException>(() => VeilNetPlan.ValidateGroup([a, b]));
    }

    [Fact]
    public void NewSessionCanWithdrawAndNarrowButNeverWidenRoutes()
    {
        var o = Config();
        o.DynamicRoutes = true;
        var policy = new VeilNetPlan(o);
        const string hello = "routes/1|1120|10.88.0.2|10.88.0.1|";
        var packet = Convert.FromHexString("450000140000000040010000c0a80102c0a80203");
        var active = policy.Negotiate(hello + "192.168.2.0/25", true)!;
        Assert.True(active.Allows(packet, false));
        Assert.False(policy.Negotiate(hello)!.Allows(packet, false));
        packet[19] = 200;
        Assert.False(active.Allows(packet, false));
        foreach (var bad in new[] { "192.168.2.0/23", "192.168.3.0/24", "0.0.0.0/0",
            "192.168.2.0/24,192.168.2.1/32", "192.168.2.5/24", "10.88.0.2/32" })
            Assert.Null(policy.Negotiate(hello + bad));
        Assert.Null(policy.Negotiate(hello.Replace("1120", "900")));
        Assert.Null(policy.Negotiate("veilnet/1", true));
        Assert.Null(new VeilNetPlan(Config()).Negotiate(hello));
    }

    [Fact]
    public void SiteAndUserMustBothGrantTheNetwork()
    {
        const string network = "net://office";
        var config = new VeilRelayOptions
        {
            Users = [new() { Name = "tester", Token = "token", AllowedTargets = [network], AllowedSites = ["office"] }],
            Sites = [new() { Id = "office", Token = "site" }]
        };
        var challenge = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var proof = RelayProtocol.ComputeClientProof("token", "tester", "office", network, challenge);
        bool CanConnect() => VeilRelayAuth.AuthenticateAndAuthorizeClient(config, "tester", "office",
            network, challenge, proof, DateTimeOffset.UtcNow).Ok;
        Assert.False(CanConnect());
        config.Sites[0].AllowedTargets = ["*"];
        Assert.False(CanConnect());
        config.Sites[0].AllowedTargets = [network];
        Assert.True(CanConnect());
        config.Users[0].AllowedTargets = ["*"];
        Assert.False(CanConnect());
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
    [InlineData(false)]
    [InlineData(true)]
    public void RelayBurstWaitIsLocalAndOptIn(bool dynamicRoutes)
    {
        var cfg = Config();
        cfg.DynamicRoutes = dynamicRoutes;
        var original = new VeilNetPlan(cfg);
        Assert.False(original.EnableRelayBurstWait);
        cfg.EnableRelayBurstWait = true;
        var enabled = new VeilNetPlan(cfg);
        Assert.Equal(original.Announcement, enabled.Announcement);
        Assert.Equal(original.Confirmation, enabled.Confirmation);
        Assert.Equal(original.Expected, enabled.Expected);

        var hello = dynamicRoutes ? $"routes/1|{cfg.Mtu}|{cfg.Peer}|{cfg.Address}|" : original.Expected;
        Assert.False(Assert.IsType<VeilNetPlan>(original.Negotiate(hello)).EnableRelayBurstWait);
        Assert.True(Assert.IsType<VeilNetPlan>(enabled.Negotiate(hello)).EnableRelayBurstWait);
    }

    [Fact]
    public void SendRateDoesNotChangeTheRouteContract()
    {
        var cfg = Config();
        cfg.DynamicRoutes = true;
        var original = new VeilNetPlan(cfg);
        Assert.Equal(0, original.SendRateKbps);
        foreach (var invalid in new[] { -1, 1, 63, 10_000_001 })
        {
            cfg.SendRateKbps = invalid;
            Assert.Throws<ArgumentException>(() => new VeilNetPlan(cfg));
        }
        var hello = $"routes/1|{cfg.Mtu}|{cfg.Peer}|{cfg.Address}|";
        foreach (var rate in new[] { 0, 64, 24000, 10_000_000 })
        {
            cfg.SendRateKbps = rate;
            var plan = new VeilNetPlan(cfg);
            Assert.Equal(original.Announcement, plan.Announcement);
            Assert.Equal(original.Contract, plan.Contract);
            Assert.Equal(rate, Assert.IsType<VeilNetPlan>(plan.Negotiate(hello)).SendRateKbps);
        }
    }

    [Fact]
    public void QueueBudgetIsBoundedAndLocalAcrossNegotiation()
    {
        var cfg = Config();
        cfg.DynamicRoutes = true;
        Assert.Equal(128, new VeilNetPlan(cfg).SendQueueCapacity);
        foreach (var invalid in new[] { 7, 513 })
        {
            cfg.SendQueueCapacity = invalid;
            Assert.Throws<ArgumentException>(() => new VeilNetPlan(cfg));
        }
        var hello = $"routes/1|{cfg.Mtu}|{cfg.Peer}|{cfg.Address}|";
        foreach (var capacity in new[] { 8, 512 })
        {
            cfg.SendQueueCapacity = capacity;
            var active = new VeilNetPlan(cfg).Negotiate(hello);
            Assert.Equal(capacity, Assert.IsType<VeilNetPlan>(active).SendQueueCapacity);
        }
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

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DatagramSessionRejectsMismatchedCredentials(bool badPin)
    {
        if (Environment.GetEnvironmentVariable("VEIL_REQUIRE_DGRAM") != "1" && !QuicDatagramLink.Available) return;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        var ticket = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        await using var server = new QuicDatagramLink(true, new(IPAddress.Loopback, 0));
        var (port, pin) = await server.ListenAsync(ticket, ct);
        if (badPin) pin[0] ^= 1;
        else ticket[0] ^= 1;
        await using var client = new QuicDatagramLink(false, new(IPAddress.Loopback, port));
        await Assert.ThrowsAnyAsync<IOException>(() => client.ConfirmAsync(ticket, pin, ct));
        Assert.False(ct.IsCancellationRequested);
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
            // Read a real UDP/IP packet from the driver and inject its echo.
            // Swapping both endpoints preserves IPv4 and UDP checksums.
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var address = IPAddress.Parse(cfg.Address);
            var peer = IPAddress.Parse(cfg.Peer);
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            try { udp.Connect(peer, 38651); }
            catch (SocketException)
            {
                using var routes = System.Diagnostics.Process.Start("route.exe", "print 10.88.*");
                routes?.WaitForExit(3000);
                throw;
            }
            byte[] payload = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            var packet = new byte[65535];
            int n;
            await udp.SendAsync(payload, deadline.Token);
            do
            {
                n = dev.Read(packet, deadline.Token);
            } while (n != 60 || packet[9] != 17 || !packet.AsSpan(28, 32).SequenceEqual(payload));
            Assert.True(plan.Allows(packet.AsSpan(0, n), false));
            Assert.Equal(address, new IPAddress(packet.AsSpan(12, 4)));
            for (int i = 0; i < 4; i++) (packet[12+i], packet[16+i]) = (packet[16+i], packet[12+i]);
            for (int i = 0; i < 2; i++) (packet[20+i], packet[22+i]) = (packet[22+i], packet[20+i]);
            Assert.True(plan.Allows(packet.AsSpan(0, n), true));
            Assert.True(dev.Write(packet, n));
            Assert.Equal(payload, (await udp.ReceiveAsync(deadline.Token)).Buffer);
            using var stop = new CancellationTokenSource(500);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.Run(() =>
            {
                var data = new byte[65535];
                while (true) dev.Read(data, stop.Token);
            }));
        }
    }
}

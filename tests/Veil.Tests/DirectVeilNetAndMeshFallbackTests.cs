using System.Buffers.Binary;
using System.Net;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Veil.Agent;
using Veil.Client;
using Veil.Server;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;
using ClientPacketDevice = Veil.Client.Core.IPacketDevice;
using ClientVeilNetOptions = Veil.Client.Core.VeilNetOptions;
using ClientVeilNetPlan = Veil.Client.Core.VeilNetPlan;
using ServerPacketDevice = Veil.Server.Core.IPacketDevice;
using ServerVeilNetOptions = Veil.Server.Core.VeilNetOptions;

namespace Veil.Tests;

public sealed class DirectVeilNetAndMeshFallbackTests
{
    [Theory]
    [InlineData(0, 0)]
    [InlineData(256, 512)]
    public async Task DirectMode_VeilNet_OverH2_ForwardsAllowedPrivateIpv4_AndDropsPublicOrUnlisted(
        int clientRate, int serverRate)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var cert = HttpStreamTransportTests.CreateLoopbackCert();
        using var serverDev = new MemoryServerDevice();
        using var clientDev = new MemoryClientDevice();

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                lo.UseHttps(cert);
            });
        });
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "m12-direct-vnet-secret";
            o.AllowedTargets = ["net://office"];
            o.FallbackToNextMiddleware = true;
            o.Padding = "bucket";
            o.VeilNet = new ServerVeilNetOptions
            {
                Interface = "veil0",
                Address = "10.88.0.2",
                Peer = "10.88.0.1",
                LocalSubnets = ["192.168.121.0/24"],
                RemoteSubnets = ["192.168.124.0/24"],
                Mtu = 1120,
                SendRateKbps = serverRate,
                RouteMetric = 500
            };
            o.DeviceFactory = (_, _) => Task.FromResult<ServerPacketDevice>(serverDev);
        });

        await using var app = builder.Build();
        app.UseVeil();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync("decoy-site-200");
        });
        await app.StartAsync(cts.Token);

        var port = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!
            .Addresses.Select(a => new Uri(a).Port).First();

        // 1) Normal HTTPS GET on the same path falls back to decoy website
        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://127.0.0.1:{port}") };
        var decoyResp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.OK, decoyResp.StatusCode);
        Assert.Equal("decoy-site-200", await decoyResp.Content.ReadAsStringAsync(cts.Token));

        // 2) Client connects directly to net://office over H2 + v2 bucket padding
        var client = new TunnelClient(new ClientOptions
        {
            Server = new Uri($"h2://127.0.0.1:{port}/api/v1/stream"),
            Token = "m12-direct-vnet-secret",
            Local = "veil0",
            Remote = "net://office",
            Insecure = true,
            Reconnect = false,
            Padding = Veil.Client.Core.PaddingMode.Bucket,
            VeilNet = new ClientVeilNetOptions
            {
                Interface = "veil0",
                Address = "10.88.0.1",
                Peer = "10.88.0.2",
                LocalSubnets = ["192.168.124.0/24"],
                RemoteSubnets = ["192.168.121.0/24"],
                Mtu = 1120,
                SendRateKbps = clientRate,
                RouteMetric = 500
            },
            DeviceFactory = (_, _) => Task.FromResult<ClientPacketDevice>(clientDev)
        }, new Log(ClientLogLevel.Error));

        var runTask = client.RunAsync(cts.Token);

        // Inject disallowed packets FIRST: public IP (8.8.8.8) and unlisted private IP (172.16.99.1)
        var publicPkt = BuildIpv4Packet("10.88.0.1", "8.8.8.8", [1, 2, 3, 4]);
        var unlistedPkt = BuildIpv4Packet("10.88.0.1", "172.16.99.1", [5, 6, 7, 8]);
        clientDev.Inject(publicPkt);
        clientDev.Inject(unlistedPkt);

        // Inject allowed packets (virtual IP and LAN subnet)
        var vipPkt = BuildIpv4Packet("10.88.0.1", "10.88.0.2", [10, 20, 30, 40]);
        var lanPkt = BuildIpv4Packet("192.168.124.111", "192.168.121.254", [11, 22, 33, 44]);
        clientDev.Inject(vipPkt);
        clientDev.Inject(lanPkt);

        // Server must receive ONLY the two allowed packets in order
        var recv1 = await serverDev.NextWrittenAsync(cts.Token);
        var recv2 = await serverDev.NextWrittenAsync(cts.Token);
        Assert.Equal(vipPkt, recv1);
        Assert.Equal(lanPkt, recv2);

        // Reverse direction: server -> client allowed packet
        var replyPkt = BuildIpv4Packet("192.168.121.254", "192.168.124.111", [99, 88, 77, 66]);
        serverDev.Inject(replyPkt);
        var clientRecv = await clientDev.NextWrittenAsync(cts.Token);
        Assert.Equal(replyPkt, clientRecv);

        // Fill both directions with maximum-sized padded frames. The packet
        // identifier changes but neither flow's addresses nor its ports do.
        var up = BuildIpv4Packet("10.88.0.1", "10.88.0.2", new byte[1100]);
        var down = BuildIpv4Packet("10.88.0.2", "10.88.0.1", new byte[1100]);
        for (byte id = 1; id <= 24; id++)
        {
            up[5] = down[5] = id;
            clientDev.Inject(up.ToArray());
            serverDev.Inject(down.ToArray());
        }
        for (byte id = 1; id <= 24; id++)
        {
            up[5] = down[5] = id;
            Assert.Equal(up, await serverDev.NextWrittenAsync(cts.Token));
            Assert.Equal(down, await clientDev.NextWrittenAsync(cts.Token));
        }

        cts.Cancel();
        try { await runTask; } catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task DirectMode_VeilNet_RejectsWildcardAndUnlistedTarget()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var cert = HttpStreamTransportTests.CreateLoopbackCert();
        var deviceOpened = false;

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                lo.UseHttps(cert);
            });
        });
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "m12-wildcard-secret";
            o.AllowedTargets = ["*"]; // Wildcard must NEVER authorize net://
            o.VeilNet = new ServerVeilNetOptions
            {
                Interface = "veil0",
                Address = "10.88.0.2",
                Peer = "10.88.0.1",
                LocalSubnets = ["192.168.121.0/24"],
                RemoteSubnets = ["192.168.124.0/24"]
            };
            o.DeviceFactory = (_, _) =>
            {
                deviceOpened = true;
                return Task.FromResult<ServerPacketDevice>(new MemoryServerDevice());
            };
        });

        await using var app = builder.Build();
        app.UseVeil();
        await app.StartAsync(cts.Token);
        var port = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!
            .Addresses.Select(a => new Uri(a).Port).First();

        var client = new TunnelClient(new ClientOptions
        {
            Server = new Uri($"h2://127.0.0.1:{port}/api/v1/stream"),
            Token = "m12-wildcard-secret",
            Local = "veil0",
            Remote = "net://office",
            Insecure = true,
            Reconnect = false,
            VeilNet = new ClientVeilNetOptions
            {
                Interface = "veil0",
                Address = "10.88.0.1",
                Peer = "10.88.0.2",
                LocalSubnets = ["192.168.124.0/24"],
                RemoteSubnets = ["192.168.121.0/24"]
            },
            DeviceFactory = (_, _) => Task.FromResult<ClientPacketDevice>(new MemoryClientDevice())
        }, new Log(ClientLogLevel.Error));

        var ex = await Assert.ThrowsAsync<IOException>(() => client.RunAsync(cts.Token));
        Assert.Contains("not allowed", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(deviceOpened);
    }

    [Fact]
    public void VeilNetPlan_RouteMetric_ValidationAndRejection()
    {
        var valid = new ClientVeilNetOptions
        {
            Address = "10.88.0.1",
            Peer = "10.88.0.2",
            LocalSubnets = ["192.168.124.0/24"],
            RemoteSubnets = ["192.168.121.0/24"],
            RouteMetric = 500,
            DynamicRoutes = true
        };
        var plan = new ClientVeilNetPlan(valid);
        Assert.Equal(500, plan.RouteMetric);

        var peerAnnouncement = "routes/1|1120|10.88.0.2|10.88.0.1|192.168.121.0/24";
        var negotiated = plan.Negotiate(peerAnnouncement);
        Assert.NotNull(negotiated);
        Assert.Equal(500, negotiated!.RouteMetric);

        // Out-of-range RouteMetric rejected
        valid.RouteMetric = -1;
        Assert.Throws<ArgumentException>(() => new ClientVeilNetPlan(valid));
        valid.RouteMetric = 10001;
        Assert.Throws<ArgumentException>(() => new ClientVeilNetPlan(valid));

        // Public CIDR / default route always rejected
        var bad = new ClientVeilNetOptions
        {
            Address = "10.88.0.1",
            Peer = "10.88.0.2",
            LocalSubnets = ["192.168.124.0/24"],
            RemoteSubnets = ["0.0.0.0/0"]
        };
        Assert.Throws<ArgumentException>(() => new ClientVeilNetPlan(bad));
    }

    [Fact]
    public void MeshRoute_AcceptsVeilNetMetric500AsFallback_AndMultiFallbackList()
    {
        var options = new MeshOptions
        {
            Interface = "mesh",
            FallbackInterfaces = ["wg1", "veil0"],
            Links =
            [
                new MeshLink
                {
                    PublicKey = Convert.ToBase64String(new byte[32]),
                    Probe = "10.221.0.1",
                    Subnets = ["192.168.121.0/24"]
                }
            ]
        };

        Assert.True(MeshRoute.Valid(options));
        Assert.Equal(["wg1", "veil0"], options.AllFallbackInterfaces().ToArray());

        // Single veil0 route with metric 500 counts as valid fallback
        var jsonVeilOnly = """
            [{"dst":"192.168.121.0/24","dev":"veil0","metric":500}]
            """;
        var (found1, fallback1) = MeshRoute.InspectRouteJson(jsonVeilOnly, "mesh", options.AllFallbackInterfaces().ToArray());
        Assert.False(found1);
        Assert.True(fallback1);

        // Both mesh metric 42 (proto 242) and veil0 metric 500 present
        var jsonBoth = """
            [
              {"dst":"192.168.121.0/24","dev":"mesh","protocol":"242","metric":42},
              {"dst":"192.168.121.0/24","dev":"veil0","metric":500}
            ]
            """;
        var (found2, fallback2) = MeshRoute.InspectRouteJson(jsonBoth, "mesh", options.AllFallbackInterfaces().ToArray());
        Assert.True(found2);
        Assert.True(fallback2);

        // metric <= 42 or route with gateway must NOT count as fallback
        var jsonInvalidMetric = """
            [{"dst":"192.168.121.0/24","dev":"veil0","metric":42}]
            """;
        var (_, fallbackBadMetric) = MeshRoute.InspectRouteJson(jsonInvalidMetric, "mesh", options.AllFallbackInterfaces().ToArray());
        Assert.False(fallbackBadMetric);

        var jsonNoMetric = """
            [{"dst":"192.168.121.0/24","dev":"veil0"}]
            """;
        var (_, fallbackNoMetric) = MeshRoute.InspectRouteJson(jsonNoMetric, "mesh", options.AllFallbackInterfaces().ToArray());
        Assert.False(fallbackNoMetric);

        // Invalid fallback interface (same as mesh) rejected
        options.FallbackInterfaces = ["mesh"];
        Assert.False(MeshRoute.Valid(options));
    }

    private static byte[] BuildIpv4Packet(string srcIp, string dstIp, byte[] payload)
    {
        var total = 20 + payload.Length;
        var pkt = new byte[total];
        pkt[0] = 0x45; // IPv4, IHL=5
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)total);
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        IPAddress.Parse(srcIp).TryWriteBytes(pkt.AsSpan(12, 4), out _);
        IPAddress.Parse(dstIp).TryWriteBytes(pkt.AsSpan(16, 4), out _);
        payload.CopyTo(pkt, 20);
        return pkt;
    }

    private sealed class MemoryServerDevice : ServerPacketDevice
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
        public void Inject(byte[] packet) => _inbound.Writer.TryWrite(packet);
        public Task<byte[]> NextWrittenAsync(CancellationToken ct) => _written.Reader.ReadAsync(ct).AsTask();
        public void DiscardPending() { while (_inbound.Reader.TryRead(out _)) { } }
        public int Read(byte[] buffer, CancellationToken stop)
        {
            var pkt = _inbound.Reader.ReadAsync(stop).AsTask().GetAwaiter().GetResult();
            pkt.CopyTo(buffer, 0);
            return pkt.Length;
        }
        public bool Write(byte[] packet, int length) => _written.Writer.TryWrite(packet.AsSpan(0, length).ToArray());
        public void Dispose() { _inbound.Writer.TryComplete(); _written.Writer.TryComplete(); }
    }

    private sealed class MemoryClientDevice : ClientPacketDevice
    {
        private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
        public void Inject(byte[] packet) => _inbound.Writer.TryWrite(packet);
        public Task<byte[]> NextWrittenAsync(CancellationToken ct) => _written.Reader.ReadAsync(ct).AsTask();
        public void DiscardPending() { while (_inbound.Reader.TryRead(out _)) { } }
        public int Read(byte[] buffer, CancellationToken stop)
        {
            var pkt = _inbound.Reader.ReadAsync(stop).AsTask().GetAwaiter().GetResult();
            pkt.CopyTo(buffer, 0);
            return pkt.Length;
        }
        public bool Write(byte[] packet, int length) => _written.Writer.TryWrite(packet.AsSpan(0, length).ToArray());
        public void Dispose() { _inbound.Writer.TryComplete(); _written.Writer.TryComplete(); }
    }
}

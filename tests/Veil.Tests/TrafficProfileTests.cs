using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Veil.Agent;
using Veil.Client;
using Veil.Core;
using Veil.Server;
using Veil.Server.Relay;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;
using VeilPadding = Veil.Core.PaddingMode;

namespace Veil.Tests;

public sealed class TrafficProfileTests
{
    [Fact]
    public async Task VeilCrypto_V1Client_InteropsWithV2Server()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var c2s = new MemoryQueue();
        var s2c = new MemoryQueue();

        var serverTask = VeilCrypto.ServerHandshakeAsync(
            c2s.ReadIntoAsync, s2c.WriteAsync, "shared-token", VeilCrypto.DirectHkdfInfo, cts.Token,
            preferredPadding: VeilPadding.Bucket);
        var clientTask = VeilCrypto.ClientHandshakeAsync(
            s2c.ReadIntoAsync, c2s.WriteAsync, "shared-token", VeilCrypto.DirectHkdfInfo, cts.Token,
            paddingMode: VeilPadding.None);

        using var server = await serverTask;
        using var client = await clientTask;

        Assert.False(client.IsPaddedV2);
        Assert.False(server.IsPaddedV2);
        Assert.Equal(client.TranscriptHash.ToArray(), server.TranscriptHash.ToArray());

        var msg = Encoding.UTF8.GetBytes("v1-compat-payload");
        var frame = client.Seal(msg);
        Assert.Equal(VeilCrypto.NonceLen + msg.Length + VeilCrypto.TagLen, frame.Length);
        var plain = new byte[128];
        var len = server.Open(frame, plain);
        Assert.Equal(msg, plain.AsSpan(0, len).ToArray());
    }

    [Fact]
    public async Task VeilCrypto_V2Handshake_LengthsVary_AndTranscriptPreventsTampering()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var clientHelloLens = new HashSet<int>();
        var serverHelloLens = new HashSet<int>();

        for (var i = 0; i < 16; i++)
        {
            var c2s = new MemoryQueue();
            var s2c = new MemoryQueue();
            var serverTask = VeilCrypto.ServerHandshakeAsync(
                c2s.ReadIntoAsync, s2c.WriteAsync, "tok", VeilCrypto.DirectHkdfInfo, cts.Token,
                preferredPadding: VeilPadding.Random);
            var clientTask = VeilCrypto.ClientHandshakeAsync(
                s2c.ReadIntoAsync, c2s.WriteAsync, "tok", VeilCrypto.DirectHkdfInfo, cts.Token,
                paddingMode: VeilPadding.Random);

            using var server = await serverTask;
            using var client = await clientTask;
            Assert.True(server.IsPaddedV2);
            Assert.True(client.IsPaddedV2);
            clientHelloLens.Add(c2s.LastLength);
            serverHelloLens.Add(s2c.LastLength);
        }

        Assert.True(clientHelloLens.Count > 1, "v2 ClientHello lengths should vary with random padding");
        Assert.True(serverHelloLens.Count > 1, "v2 ServerHello lengths should vary with random padding");

        // Tampering with handshake padding must cause transcript mismatch
        var c2sTamper = new MemoryQueue { FlipLastByte = true };
        var s2cTamper = new MemoryQueue();
        var sTask = VeilCrypto.ServerHandshakeAsync(
            c2sTamper.ReadIntoAsync, s2cTamper.WriteAsync, "tok", VeilCrypto.DirectHkdfInfo, cts.Token,
            preferredPadding: VeilPadding.Bucket);
        var cTask = VeilCrypto.ClientHandshakeAsync(
            s2cTamper.ReadIntoAsync, c2sTamper.WriteAsync, "tok", VeilCrypto.DirectHkdfInfo, cts.Token,
            paddingMode: VeilPadding.Bucket);
        using var s = await sTask;
        using var c = await cTask;
        Assert.NotEqual(c.TranscriptHash.ToArray(), s.TranscriptHash.ToArray());
    }

    [Fact]
    public async Task VeilCrypto_V2Padding_RandomAndBucket_RoundTripAndShape()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        // 1) Random padding produces varying lengths for identical small inputs
        {
            var c2s = new MemoryQueue();
            var s2c = new MemoryQueue();
            var st = VeilCrypto.ServerHandshakeAsync(c2s.ReadIntoAsync, s2c.WriteAsync, "k", VeilCrypto.DirectHkdfInfo, cts.Token, VeilPadding.Random);
            var ct = VeilCrypto.ClientHandshakeAsync(s2c.ReadIntoAsync, c2s.WriteAsync, "k", VeilCrypto.DirectHkdfInfo, cts.Token, VeilPadding.Random);
            using var server = await st;
            using var client = await ct;

            var sample = Encoding.UTF8.GetBytes("hi");
            var lens = new HashSet<int>();
            var plain = new byte[512];
            for (var i = 0; i < 20; i++)
            {
                var sealedFrame = client.Seal(sample);
                lens.Add(sealedFrame.Length);
                var n = server.Open(sealedFrame, plain);
                Assert.Equal(sample, plain.AsSpan(0, n).ToArray());
            }
            Assert.True(lens.Count > 1, "Random padding should yield multiple ciphertext sizes");
        }

        // 2) Bucket padding aligns inner payloads to standard buckets
        {
            var c2s = new MemoryQueue();
            var s2c = new MemoryQueue();
            var st = VeilCrypto.ServerHandshakeAsync(c2s.ReadIntoAsync, s2c.WriteAsync, "k", VeilCrypto.DirectHkdfInfo, cts.Token, VeilPadding.Bucket);
            var ct = VeilCrypto.ClientHandshakeAsync(s2c.ReadIntoAsync, c2s.WriteAsync, "k", VeilCrypto.DirectHkdfInfo, cts.Token, VeilPadding.Bucket);
            using var server = await st;
            using var client = await ct;

            int[] sizes = [1, 10, 62, 63, 200, 511, 600, 1000, 1120, 4096, 32768, 65507, 65535];
            var plain = new byte[65535];
            foreach (var sz in sizes)
            {
                var payload = RandomNumberGenerator.GetBytes(sz);
                var sealedFrame = client.Seal(payload);
                var innerLen = sealedFrame.Length - VeilCrypto.NonceLen - VeilCrypto.TagLen;
                if (sz <= 62) Assert.Equal(64, innerLen);
                else if (sz == 63) Assert.Equal(128, innerLen);
                else if (sz == 200) Assert.Equal(256, innerLen);
                else if (sz is 511 or 600 or 1000) Assert.Equal(1024, innerLen);
                else if (sz == 1120) Assert.Equal(1408, innerLen);
                else Assert.Equal(0, innerLen % 256);

                var n = server.Open(sealedFrame, plain);
                Assert.Equal(payload, plain.AsSpan(0, n).ToArray());
            }
        }
    }

    [Fact]
    public async Task DirectAndRelay_H2WithBucketPaddingAndCustomContentType_EndToEnd()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var cert = HttpStreamTransportTests.CreateLoopbackCert();
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        const string customCt = "application/grpc";

        // 1) Direct Mode H2 + Bucket Padding + Custom Content-Type + Custom Headers
        string? observedHeader = null;
        var directBuilder = WebApplication.CreateBuilder();
        directBuilder.Logging.ClearProviders();
        directBuilder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                lo.UseHttps(cert);
            });
        });
        directBuilder.Services.AddVeil(o =>
        {
            o.Path = "/grpc.v1.Stream/Sync";
            o.Token = "m11-direct-secret";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
            o.Padding = "bucket";
            o.StreamContentType = customCt;
        });

        await using var directApp = directBuilder.Build();
        directApp.Use(async (ctx, next) =>
        {
            observedHeader = ctx.Request.Headers["X-Client-App"].FirstOrDefault();
            await next();
        });
        directApp.UseVeil();
        await directApp.StartAsync(cts.Token);

        var directPort = GetPort(directApp);
        var directClient = new TunnelClient(new ClientOptions
        {
            Server = new Uri($"h2://127.0.0.1:{directPort}/grpc.v1.Stream/Sync"),
            Token = "m11-direct-secret",
            Local = "127.0.0.1:0",
            Remote = $"127.0.0.1:{echoPort}",
            Insecure = true,
            Reconnect = false,
            Padding = Veil.Client.Core.PaddingMode.Bucket,
            StreamContentType = customCt,
            CustomHeaders = new Dictionary<string, string>
            {
                ["X-Client-App"] = "sync-worker/2.1",
                ["Host"] = "should-be-filtered.invalid"
            }
        }, new Log(ClientLogLevel.Error));

        var directEp = directClient.Listen();
        var directTask = directClient.RunAsync(cts.Token);

        var burst = RandomNumberGenerator.GetBytes(128 * 1024);
        using (var tcp = new TcpClient { NoDelay = true })
        {
            await tcp.ConnectAsync(directEp.Address, directEp.Port, cts.Token);
            await using var stream = tcp.GetStream();
            var w = stream.WriteAsync(burst, cts.Token).AsTask();
            var r = new byte[burst.Length];
            await stream.ReadExactlyAsync(r, cts.Token);
            await w;
            Assert.Equal(burst, r);
        }
        Assert.Equal("sync-worker/2.1", observedHeader);

        // 2) Relay Mode H2 + Bucket Padding + Custom Content-Type
        var relayBuilder = WebApplication.CreateBuilder();
        relayBuilder.Logging.ClearProviders();
        relayBuilder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                lo.UseHttps(cert);
            });
        });
        relayBuilder.Services.AddVeilRelay(o =>
        {
            o.Path = "/grpc.v1.Stream/Relay";
            o.Padding = "bucket";
            o.StreamContentType = customCt;
            o.Sites = [new RelaySiteOptions { Id = "m11-site", Token = "m11-site-sec", Enabled = true }];
            o.Users =
            [
                new RelayUserOptions
                {
                    Name = "m11-user",
                    Token = "m11-user-sec",
                    Enabled = true,
                    AllowedSites = ["m11-site"],
                    AllowedTargets = [$"127.0.0.1:{echoPort}"]
                }
            ];
        });

        await using var relayApp = relayBuilder.Build();
        var registry = relayApp.Services.GetRequiredService<VeilRelayRegistry>();
        relayApp.UseVeilRelay();
        await relayApp.StartAsync(cts.Token);

        var relayUri = new Uri($"h2://127.0.0.1:{GetPort(relayApp)}/grpc.v1.Stream/Relay");
        var agentMonitor = new StaticOptionsMonitor<AgentOptions>(new AgentOptions
        {
            Enabled = true,
            RelayUrl = relayUri.ToString(),
            SiteId = "m11-site",
            Token = "m11-site-sec",
            AllowedTargets = [$"127.0.0.1:{echoPort}"],
            Insecure = true,
            Padding = "bucket",
            StreamContentType = customCt,
            HeartbeatInterval = TimeSpan.FromSeconds(5),
            HeartbeatTimeout = TimeSpan.FromSeconds(5),
            HeartbeatJitterPercent = 20
        });
        var agent = new AgentWorker(agentMonitor, NullLogger<AgentWorker>.Instance);
        await agent.StartAsync(cts.Token);
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (registry.OnlineAgentCount < 1 && DateTime.UtcNow < deadline)
                await Task.Delay(50, cts.Token);
            Assert.Equal(1, registry.OnlineAgentCount);

            var relayClient = new TunnelClient(new ClientOptions
            {
                Server = relayUri,
                Site = "m11-site",
                User = "m11-user",
                Token = "m11-user-sec",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{echoPort}",
                Insecure = true,
                Reconnect = false,
                Padding = Veil.Client.Core.PaddingMode.Bucket,
                StreamContentType = customCt
            }, new Log(ClientLogLevel.Error));

            var relayEp = relayClient.Listen();
            var relayTask = relayClient.RunAsync(cts.Token);

            using (var tcp = new TcpClient { NoDelay = true })
            {
                await tcp.ConnectAsync(relayEp.Address, relayEp.Port, cts.Token);
                await using var stream = tcp.GetStream();
                var w = stream.WriteAsync(burst, cts.Token).AsTask();
                var r = new byte[burst.Length];
                await stream.ReadExactlyAsync(r, cts.Token);
                await w;
                Assert.Equal(burst, r);
            }

            cts.Cancel();
            try { await Task.WhenAll(directTask, relayTask); } catch (OperationCanceledException) { }
        }
        finally
        {
            await agent.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void HeartbeatJitter_StaysWithinBounds()
    {
        var baseInterval = TimeSpan.FromSeconds(20);
        Assert.Equal(baseInterval, TrafficProfile.ComputeJitteredDelay(baseInterval, 0, 0.0));
        Assert.Equal(baseInterval, TrafficProfile.ComputeJitteredDelay(baseInterval, 0, 1.0));

        Assert.Equal(TimeSpan.FromSeconds(15), TrafficProfile.ComputeJitteredDelay(baseInterval, 25, 0.0));
        Assert.Equal(TimeSpan.FromSeconds(20), TrafficProfile.ComputeJitteredDelay(baseInterval, 25, 0.5));
        Assert.Equal(TimeSpan.FromSeconds(25), TrafficProfile.ComputeJitteredDelay(baseInterval, 25, 1.0));

        // Clamps jitter percent to 50 and minimum interval to 1 second
        Assert.Equal(TimeSpan.FromSeconds(1), TrafficProfile.ComputeJitteredDelay(TimeSpan.FromMilliseconds(500), 80, 0.0));
    }

    private static int GetPort(WebApplication app)
    {
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
        return new Uri(addresses.Addresses.First()).Port;
    }

    private sealed class MemoryQueue
    {
        private readonly System.Threading.Channels.Channel<byte[]> _channel =
            System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public int LastLength { get; private set; }
        public bool FlipLastByte { get; set; }

        public Task WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            var copy = data.ToArray();
            LastLength = copy.Length;
            if (FlipLastByte && copy.Length > 0)
                copy[^1] ^= 0xFF;
            _channel.Writer.TryWrite(copy);
            return Task.CompletedTask;
        }

        public async Task<int> ReadIntoAsync(byte[] dst, CancellationToken ct)
        {
            var item = await _channel.Reader.ReadAsync(ct);
            item.CopyTo(dst, 0);
            return item.Length;
        }
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable OnChange(Action<T, string?> listener) => NoopDisposable.Instance;
        private sealed class NoopDisposable : IDisposable
        {
            public static readonly NoopDisposable Instance = new();
            public void Dispose() { }
        }
    }
}

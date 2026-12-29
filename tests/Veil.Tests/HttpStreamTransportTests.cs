using System.Net;
using System.Net.Quic;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Veil.Agent;
using Veil.Client;
using Veil.Client.Core;
using Veil.Core;
using Veil.Server;
using Veil.Server.Relay;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;
using ClientOutboundLink = Veil.Client.Core.OutboundLink;
using ClientProtocol = Veil.Client.Core.RelayProtocol;
using ClientRelayPolicy = Veil.Client.Core.RelayPolicy;

namespace Veil.Tests;

public sealed class HttpStreamTransportTests
{
    [Fact]
    public async Task DirectMode_H2_FullDuplex_SingleConnectionMultiplexAndFallbackCoexist()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var cert = CreateLoopbackCert();
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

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
            o.Token = "h2-direct-secret";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
            o.FallbackToNextMiddleware = true;
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync($"real-site:{ctx.Request.Path}");
        });
        await app.StartAsync(cts.Token);

        var port = GetPort(app);

        // 1) Normal HTTPS GET on the exact same path hits the decoy site
        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri($"https://127.0.0.1:{port}") };
        var decoyResp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.OK, decoyResp.StatusCode);
        Assert.Equal("real-site:/api/v1/stream", await decoyResp.Content.ReadAsStringAsync(cts.Token));

        // 2) Three concurrent h2:// tunnels multiplexed over the same TLS endpoint
        var h2Uri = new Uri($"h2://127.0.0.1:{port}/api/v1/stream");
        var client = new TunnelClient(new ClientOptions
        {
            Server = h2Uri,
            Token = "h2-direct-secret",
            Local = "127.0.0.1:0",
            Remote = $"127.0.0.1:{echoPort}",
            Insecure = true,
            Reconnect = false
        }, new Log(ClientLogLevel.Error));

        var localEp = client.Listen();
        var runTask = client.RunAsync(cts.Token);

        async Task RoundTripAsync(int idx)
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
            await using var stream = tcp.GetStream();
            var payload = Encoding.UTF8.GetBytes($"h2-multiplex-stream-{idx}-" + new string('X', 2048));
            await stream.WriteAsync(payload, cts.Token);
            var recv = new byte[payload.Length];
            await stream.ReadExactlyAsync(recv, cts.Token);
            Assert.Equal(payload, recv);
        }

        await Task.WhenAll(RoundTripAsync(1), RoundTripAsync(2), RoundTripAsync(3));

        cts.Cancel();
        try { await runTask; } catch (OperationCanceledException) { }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RelayMode_H2_EndToEnd_AgentAndClient_Multiplex(bool closeFirstConnection)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var cert = CreateLoopbackCert();
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);
        var connections = 0;

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                if (closeFirstConnection)
                {
                    // Simulate a relay restart before TLS is ready, without racing a port rebind.
                    lo.Use(next => connection =>
                    {
                        if (Interlocked.Increment(ref connections) > 1)
                            return next(connection);
                        connection.Abort();
                        return Task.CompletedTask;
                    });
                }
                lo.UseHttps(cert);
            });
        });
        builder.Services.AddVeilRelay(o =>
        {
            o.Path = "/api/v1/stream";
            o.FallbackToNextMiddleware = true;
            o.Sites = [new RelaySiteOptions { Id = "h2-site", Token = "h2-site-secret", Enabled = true }];
            o.Users =
            [
                new RelayUserOptions
                {
                    Name = "h2-user",
                    Token = "h2-user-secret",
                    Enabled = true,
                    AllowedSites = ["h2-site"],
                    AllowedTargets = [$"127.0.0.1:{echoPort}"]
                }
            ];
        });

        await using var app = builder.Build();
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        app.UseWebSockets();
        app.UseVeilRelay();
        app.Run(async ctx => await ctx.Response.WriteAsync("relay-decoy-ok"));
        await app.StartAsync(cts.Token);

        var port = GetPort(app);
        var h2Uri = new Uri($"h2://127.0.0.1:{port}/api/v1/stream");

        var agentMonitor = new StaticOptionsMonitor<AgentOptions>(new AgentOptions
        {
            Enabled = true,
            RelayUrl = h2Uri.ToString(),
            SiteId = "h2-site",
            Token = "h2-site-secret",
            AllowedTargets = [$"127.0.0.1:{echoPort}"],
            Insecure = true,
            ReconnectInitialDelay = TimeSpan.FromMilliseconds(100),
            HeartbeatInterval = TimeSpan.FromSeconds(5),
            HeartbeatTimeout = TimeSpan.FromSeconds(5)
        });
        using var agent = new AgentWorker(agentMonitor, NullLogger<AgentWorker>.Instance);
        await agent.StartAsync(cts.Token);

        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (registry.OnlineAgentCount < 1 && DateTime.UtcNow < deadline)
            {
                if (agent.ExecuteTask is { IsCompleted: true } worker)
                {
                    await worker;
                    Assert.Fail("Agent stopped before registering with the relay");
                }
                await Task.Delay(50, cts.Token);
            }
            Assert.Equal(1, registry.OnlineAgentCount);
            if (closeFirstConnection)
                Assert.True(Volatile.Read(ref connections) >= 2);

            var client = new TunnelClient(new ClientOptions
            {
                Server = h2Uri,
                Site = "h2-site",
                User = "h2-user",
                Token = "h2-user-secret",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{echoPort}",
                Insecure = true,
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var localEp = client.Listen();
            var runTask = client.RunAsync(cts.Token);

            var burst = RandomNumberGenerator.GetBytes(256 * 1024);
            async Task TransferAsync()
            {
                using var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
                await using var stream = tcp.GetStream();
                var writeTask = stream.WriteAsync(burst, cts.Token).AsTask();
                var recv = new byte[burst.Length];
                await stream.ReadExactlyAsync(recv, cts.Token);
                await writeTask;
                Assert.Equal(burst, recv);
            }

            await Task.WhenAll(TransferAsync(), TransferAsync());

            cts.Cancel();
            try { await runTask; } catch (OperationCanceledException) { }
        }
        finally
        {
            await agent.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task HttpsAutoScheme_DowngradesFromH3ToH2WhenUdpOrH3Unavailable()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var cert = CreateLoopbackCert();
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2; // No HTTP/3
                lo.UseHttps(cert);
            });
        });
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "https-auto-secret";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        await app.StartAsync(cts.Token);

        var port = GetPort(app);
        var autoUri = new Uri($"https://127.0.0.1:{port}/api/v1/stream");

        await using var owner = new ClientOutboundLink(insecure: true);
        var link = await owner.ConnectAsync(autoUri, cts.Token);
        Assert.Equal("h2", owner.NegotiatedTransport);

        using var crypto = await Veil.Client.Core.VeilCrypto.ClientHandshakeAsync(
            (buf, c) => Veil.Client.Core.FrameIo.ReceiveBinaryMessageAsync(link, buf, c),
            (mem, c) => link.SendAsync(mem, true, c).AsTask(),
            "https-auto-secret",
            Veil.Client.Core.VeilCrypto.DirectHkdfInfo,
            cts.Token);

        await link.SendAsync(crypto.Seal(Veil.Client.Core.RelayProtocol.EncodeOpen($"127.0.0.1:{echoPort}")), true, cts.Token);

        var sealedBuf = new byte[4096];
        var plainBuf = new byte[4096];
        var statusFrame = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(link, sealedBuf, cts.Token);
        var statusLen = crypto.Open(sealedBuf.AsSpan(0, statusFrame.Count), plainBuf);
        Assert.True(Veil.Client.Core.RelayProtocol.TryDecodeStatus(plainBuf.AsSpan(0, statusLen), out var status, out _));
        Assert.Equal(Veil.Client.Core.RelayProtocol.StatusOk, status);

        var msg = Encoding.UTF8.GetBytes("auto-h3-to-h2-ok");
        await link.SendAsync(crypto.Seal(msg), true, cts.Token);
        var echoFrame = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(link, sealedBuf, cts.Token);
        var echoLen = crypto.Open(sealedBuf.AsSpan(0, echoFrame.Count), plainBuf);
        Assert.Equal(msg, plainBuf.AsSpan(0, echoLen).ToArray());
    }

#pragma warning disable CA2252, CA1416
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RelayMode_H3_EndToEnd_WhenQuicSupported(bool startLate)
    {
        if (!QuicListener.IsSupported || !QuicConnection.IsSupported)
        {
            if (Environment.GetEnvironmentVariable("VEIL_REQUIRE_QUIC") == "1")
                Assert.Fail("CI requires native QUIC for HTTP/3 test.");
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var cert = CreateLoopbackCert();
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        var listenPort = 0;
        if (startLate)
        {
            // Fail a real QUIC dial before Kestrel is listening on this loopback authority.
            using (var reservation = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                listenPort = ((IPEndPoint)reservation.Client.LocalEndPoint!).Port;
            var unavailable = new Uri($"h3://127.0.0.1:{listenPort}/api/v1/stream");
            await using var first = new ClientOutboundLink(insecure: true);
            await Assert.ThrowsAsync<HttpRequestException>(() => first.ConnectAsync(unavailable, cts.Token));
        }

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, listenPort, lo =>
            {
                // Kestrel does not support dynamic port 0 across TCP+QUIC simultaneously.
                lo.Protocols = HttpProtocols.Http3;
                lo.UseHttps(cert);
            });
        });
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "h3-direct-secret";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        await app.StartAsync(cts.Token);

        var port = GetPort(app);
        if (startLate) Assert.Equal(listenPort, port);
        var h3Uri = new Uri($"h3://127.0.0.1:{port}/api/v1/stream");

        if (startLate)
        {
            await using var cancelled = new ClientOutboundLink(insecure: true);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => cancelled.ConnectAsync(h3Uri, new CancellationToken(canceled: true)));
        }

        await using var owner = new ClientOutboundLink(insecure: true);
        var link = await owner.ConnectAsync(h3Uri, cts.Token);
        Assert.Equal("h3", owner.NegotiatedTransport);

        using var crypto = await Veil.Client.Core.VeilCrypto.ClientHandshakeAsync(
            (buf, c) => Veil.Client.Core.FrameIo.ReceiveBinaryMessageAsync(link, buf, c),
            (mem, c) => link.SendAsync(mem, true, c).AsTask(),
            "h3-direct-secret",
            Veil.Client.Core.VeilCrypto.DirectHkdfInfo,
            cts.Token);

        await link.SendAsync(crypto.Seal(Veil.Client.Core.RelayProtocol.EncodeOpen($"127.0.0.1:{echoPort}")), true, cts.Token);
        var sealedBuf = new byte[4096];
        var plainBuf = new byte[4096];
        var statusFrame = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(link, sealedBuf, cts.Token);
        var statusLen = crypto.Open(sealedBuf.AsSpan(0, statusFrame.Count), plainBuf);
        Assert.True(Veil.Client.Core.RelayProtocol.TryDecodeStatus(plainBuf.AsSpan(0, statusLen), out var status, out _));
        Assert.Equal(Veil.Client.Core.RelayProtocol.StatusOk, status);

        var payload = Encoding.UTF8.GetBytes("h3-echo");
        await link.SendAsync(crypto.Seal(payload), true, cts.Token);
        var echoFrame = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(link, sealedBuf, cts.Token);
        var echoLen = crypto.Open(sealedBuf.AsSpan(0, echoFrame.Count), plainBuf);
        Assert.Equal(payload, plainBuf.AsSpan(0, echoLen).ToArray());
    }
#pragma warning restore CA2252, CA1416

    [Theory]
    [InlineData("h3", "net://idle", true, true, true)]
    [InlineData("h3", "net://idle", true, false, true)] // legacy Agent
    [InlineData("h3", "net://idle", false, true, false)] // legacy Client
    [InlineData("h3", "127.0.0.1:12345", true, true, false)]
    [InlineData("h2", "net://idle", true, true, false)]
    public async Task RelayNegotiatesKeepAliveOnlyForOptedInH3Networks(
        string scheme, string target, bool request, bool agentRequest, bool accepted)
    {
        if (scheme == "h3" && (!QuicListener.IsSupported || !QuicConnection.IsSupported))
        {
            Assert.NotEqual("1", Environment.GetEnvironmentVariable("VEIL_REQUIRE_QUIC"));
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = cts.Token;
        using var cert = CreateLoopbackCert();
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = scheme == "h3" ? HttpProtocols.Http3 : HttpProtocols.Http2;
            listen.UseHttps(cert);
        }));
        var userToken = Guid.NewGuid().ToString("N");
        var siteToken = Guid.NewGuid().ToString("N");
        builder.Services.AddVeilRelay(o =>
        {
            o.Sites = [new RelaySiteOptions { Id = "office", Token = siteToken, AllowedTargets = [target] }];
            o.Users = [new RelayUserOptions
            {
                Name = "home", Token = userToken, AllowedSites = ["office"], AllowedTargets = [target]
            }];
        });
        await using var app = builder.Build();
        app.UseVeilRelay();
        await app.StartAsync(ct);
        var uri = new Uri($"{scheme}://127.0.0.1:{GetPort(app)}/api/v1/stream");
        var buffer = new byte[4096];

        async Task<Veil.Client.Core.SealedChannel> OpenAsync(ClientOutboundLink owner)
        {
            var link = await owner.ConnectAsync(uri, ct);
            var crypto = await Veil.Client.Core.VeilCrypto.ClientHandshakeAsync(
                (buf, t) => Veil.Client.Core.FrameIo.ReceiveBinaryMessageAsync(link, buf, t),
                (buf, t) => link.SendAsync(buf, true, t).AsTask(),
                string.Empty, Veil.Client.Core.VeilCrypto.RelayHkdfInfo, ct);
            return new Veil.Client.Core.SealedChannel(link, crypto);
        }

        async Task ExpectStatusAsync(Veil.Client.Core.SealedChannel channel, string expected)
        {
            int n = await channel.ReceiveSealedAsync(buffer, ct);
            Assert.True(n > 0);
            Assert.True(ClientProtocol.TryDecodeStatus(buffer.AsSpan(0, n), out byte status, out string message));
            Assert.Equal(ClientProtocol.StatusOk, status);
            Assert.Equal(expected, message);
        }

        // Use separate Agent control and data streams so each direction can be checked before opening a TUN.
        await using var registration = new ClientOutboundLink(insecure: true);
        using var control = await OpenAsync(registration);
        var register = new ClientProtocol.AgentRegisterRequest
        {
            Site = "office", Targets = [target],
            Proof = ClientProtocol.ComputeAgentProof(siteToken, "office", control.TranscriptHash)
        };
        await control.SendSealedAsync(ClientProtocol.EncodeJsonFrame(ClientProtocol.MsgAgentRegister, register), ct);
        await ExpectStatusAsync(control, "registered");

        await using var client = new ClientOutboundLink(insecure: true);
        using var connect = await OpenAsync(client);
        var req = new ClientProtocol.ClientConnectRequest
        {
            Site = "office", User = "home", Target = target, NetworkKeepAlive = request,
            Proof = ClientProtocol.ComputeClientProof(userToken, "home", "office", target, connect.TranscriptHash)
        };
        await connect.SendSealedAsync(ClientProtocol.EncodeJsonFrame(ClientProtocol.MsgClientConnect, req), ct);
        int size = await control.ReceiveSealedAsync(buffer, ct);
        Assert.True(size > 0);
        Assert.True(ClientProtocol.TryDecodeJsonFrame<ClientProtocol.RelayDialCommand>(
            buffer.AsSpan(0, size), ClientProtocol.MsgRelayDial, out var dial, out var error), error);
        Assert.NotNull(dial);

        await using var agent = new ClientOutboundLink(insecure: true);
        using var attach = await OpenAsync(agent);
        var proof = ClientProtocol.ComputeAttachProof(Convert.FromBase64String(dial.Key), dial.Sid, attach.TranscriptHash);
        var data = new ClientProtocol.AgentAttachRequest { Sid = dial.Sid, Proof = proof, NetworkKeepAlive = agentRequest };
        await attach.SendSealedAsync(ClientProtocol.EncodeJsonFrame(ClientProtocol.MsgAgentAttach, data), ct);
        bool agentAccepted = accepted && agentRequest;
        await ExpectStatusAsync(attach, agentAccepted ? ClientProtocol.PairedWithKeepAlive : "paired");
        await ExpectStatusAsync(connect, accepted ? ClientProtocol.PairedWithKeepAlive : "paired");

        async Task CheckDirectionAsync(ClientOutboundLink from, ClientOutboundLink to, bool negotiated)
        {
            await from.Link!.SendAsync(ReadOnlyMemory<byte>.Empty, true, ct);
            await from.Link.SendAsync(new byte[] { 42 }, true, ct);
            if (!negotiated)
            {
                var empty = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(to.Link!, buffer, ct);
                Assert.False(empty.Closed);
                Assert.Equal(0, empty.Count);
            }
            var frame = await Veil.Client.Core.FrameIo.ReceiveFullMessageAsync(to.Link!, buffer, ct);
            Assert.Equal(1, frame.Count);
            Assert.Equal(42, buffer[0]);
        }

        await CheckDirectionAsync(client, agent, accepted);
        await CheckDirectionAsync(agent, client, agentAccepted);
        Assert.Equal(2, app.Services.GetRequiredService<VeilRelayRegistry>().ActiveRelayBytes);
    }

    [Fact]
    public void RelayPolicy_AllowsH2H3Https_AndBlocksPlaintextDowngrade()
    {
        var endpoints = ClientRelayPolicy.Endpoints(
            new Uri("https://relay.example.com/api/v1/stream"),
            ["h2://backup1.example.com/api/v1/stream", "h3://backup2.example.com/api/v1/stream", "wss://backup3.example.com/api/v1/stream"]);
        Assert.Equal(4, endpoints.Length);

        Assert.Throws<ArgumentException>(() => ClientRelayPolicy.Endpoints(
            new Uri("h2://relay.example.com/api/v1/stream"),
            ["ws://insecure.example.com/api/v1/stream"]));
        Assert.Throws<ArgumentException>(() => ClientRelayPolicy.Endpoints(
            new Uri("h3://relay.example.com/api/v1/stream"),
            ["tcp://insecure.example.com:8080"]));
        Assert.Throws<ArgumentException>(() => ClientRelayPolicy.Endpoints(
            new Uri("https://relay.example.com/api/v1/stream"),
            ["ws://insecure.example.com/api/v1/stream"]));

        Assert.True(ClientRelayPolicy.CanCoordinate(new Uri("h2://relay.example.com/api/v1/stream"), "secret", insecure: false));
        Assert.True(ClientRelayPolicy.CanCoordinate(new Uri("h3://relay.example.com/api/v1/stream"), "secret", insecure: false));
        Assert.True(ClientRelayPolicy.CanCoordinate(new Uri("https://relay.example.com/api/v1/stream"), "secret", insecure: false));
    }

    internal static X509Certificate2 CreateLoopbackCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        san.AddDnsName("localhost");
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), (string?)null);
    }

    private static int GetPort(WebApplication app)
    {
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
        return new Uri(addresses.Addresses.First()).Port;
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

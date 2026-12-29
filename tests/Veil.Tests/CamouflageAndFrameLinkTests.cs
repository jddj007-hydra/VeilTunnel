using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Veil.Agent;
using Veil.Client;
using Veil.Core;
using Veil.Relay;
using Veil.Server;
using Veil.Server.Relay;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;

namespace Veil.Tests;

public sealed class CamouflageAndFrameLinkTests
{
    [Fact]
    public async Task DirectMiddleware_DefaultNonWs_Returns400()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "direct-secret";
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync("decoy-site-ok");
        });
        await app.StartAsync(cts.Token);

        using var http = new HttpClient { BaseAddress = GetHttpBaseUri(app) };
        var resp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Equal("Bad Request", await resp.Content.ReadAsStringAsync(cts.Token));
    }

    [Fact]
    public async Task DirectMiddleware_FallbackEnabled_ProxiesNonWsAndServesWsOnSamePath()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "direct-fallback-secret";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
            o.FallbackToNextMiddleware = true;
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync($"decoy:{ctx.Request.Path}");
        });
        await app.StartAsync(cts.Token);

        // Non-WS HTTP GET on the tunnel path falls through to decoy site
        using var http = new HttpClient { BaseAddress = GetHttpBaseUri(app) };
        var resp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal("decoy:/api/v1/stream", await resp.Content.ReadAsStringAsync(cts.Token));

        // WS tunnel on the exact same path continues to work
        var client = new TunnelClient(new ClientOptions
        {
            Server = DirectModeTests.GetWsUri(app, "/api/v1/stream"),
            Token = "direct-fallback-secret",
            Local = "127.0.0.1:0",
            Remote = $"127.0.0.1:{echoPort}",
            Reconnect = false
        }, new Log(ClientLogLevel.Error));

        var localEp = client.Listen();
        var runTask = client.RunAsync(cts.Token);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
        await using var stream = tcp.GetStream();
        var msg = Encoding.UTF8.GetBytes("hello-same-path-ws");
        await stream.WriteAsync(msg, cts.Token);
        var recv = new byte[msg.Length];
        await stream.ReadExactlyAsync(recv, cts.Token);
        Assert.Equal(msg, recv);

        cts.Cancel();
        try { await runTask; } catch (OperationCanceledException) { }
    }

    [Fact]
    public async Task DirectMiddleware_ServeAsync_WorksOverNonWebSocketFrameLink()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        var opts = new VeilOptions
        {
            Token = "non-ws-streamlink-secret",
            AllowedTargets = [$"127.0.0.1:{echoPort}"]
        };
        var monitor = new StaticOptionsMonitor<VeilOptions>(opts);
        var middleware = new VeilMiddleware(
            _ => Task.CompletedTask,
            monitor,
            NullLogger<VeilMiddleware>.Instance,
            new VeilSessionGate());

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var accepted = await listener.AcceptTcpClientAsync(cts.Token);
            accepted.NoDelay = true;
            var link = new StreamLink(accepted.GetStream());
            return await middleware.ServeAsync(link, "127.0.0.1", cts.Token);
        }, cts.Token);

        using var clientTcp = new TcpClient { NoDelay = true };
        await clientTcp.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        await using var clientLink = new StreamLink(clientTcp.GetStream());

        using var crypto = await VeilCrypto.ClientHandshakeAsync(
            (buf, c) => FrameIo.ReceiveBinaryMessageAsync(clientLink, buf, c),
            (mem, c) => clientLink.SendAsync(mem, true, c).AsTask(),
            opts.Token,
            VeilCrypto.DirectHkdfInfo,
            cts.Token);

        var sealedOpen = crypto.Seal(Protocol.EncodeOpen($"127.0.0.1:{echoPort}"));
        await clientLink.SendAsync(sealedOpen, true, cts.Token);

        var statusPlain = new byte[1024];
        var statusSealed = new byte[2048];
        var statusPart = await FrameIo.ReceiveFullMessageAsync(clientLink, statusSealed, cts.Token);
        Assert.False(statusPart.Closed);
        var statusLen = crypto.Open(statusSealed.AsSpan(0, statusPart.Count), statusPlain);
        Assert.True(Protocol.TryDecodeStatus(statusPlain.AsSpan(0, statusLen), out var status, out var msg));
        Assert.Equal(Protocol.StatusOk, status);
        Assert.Equal("ok", msg);

        var payload = Encoding.UTF8.GetBytes("hello-over-raw-streamlink");
        await clientLink.SendAsync(crypto.Seal(payload), true, cts.Token);

        var echoPlain = new byte[1024];
        var echoSealed = new byte[2048];
        var echoPart = await FrameIo.ReceiveFullMessageAsync(clientLink, echoSealed, cts.Token);
        Assert.False(echoPart.Closed);
        var echoLen = crypto.Open(echoSealed.AsSpan(0, echoPart.Count), echoPlain);
        Assert.Equal(payload, echoPlain.AsSpan(0, echoLen).ToArray());

        await clientLink.DisposeAsync();
        Assert.True(await serverTask);
    }

    [Fact]
    public async Task RelayMiddleware_DefaultNonWs_Returns400()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddVeilRelay(o => o.Path = "/api/v1/stream");

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync("relay-decoy-ok");
        });
        await app.StartAsync(cts.Token);

        using var http = new HttpClient { BaseAddress = GetHttpBaseUri(app) };
        var resp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Equal("Bad Request", await resp.Content.ReadAsStringAsync(cts.Token));
    }

    [Fact]
    public async Task RelayMiddleware_FallbackEnabled_ProxiesNonWsAndServesWsRelayOnSamePath()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddVeilRelay(o =>
        {
            o.Path = "/api/v1/stream";
            o.FallbackToNextMiddleware = true;
            o.Sites = [new RelaySiteOptions { Id = "site-a", Token = "site-a-secret", Enabled = true }];
            o.Users =
            [
                new RelayUserOptions
                {
                    Name = "user-a",
                    Token = "user-a-secret",
                    Enabled = true,
                    AllowedSites = ["site-a"],
                    AllowedTargets = [$"127.0.0.1:{echoPort}"]
                }
            ];
        });

        await using var app = builder.Build();
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        app.UseWebSockets();
        app.UseVeilRelay();
        app.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync($"relay-decoy:{ctx.Request.Path}");
        });
        await app.StartAsync(cts.Token);

        var httpBase = GetHttpBaseUri(app);
        using var http = new HttpClient { BaseAddress = httpBase };
        var decoyResp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.OK, decoyResp.StatusCode);
        Assert.Equal("relay-decoy:/api/v1/stream", await decoyResp.Content.ReadAsStringAsync(cts.Token));

        var relayWsUri = DirectModeTests.GetWsUri(app, "/api/v1/stream");
        var agentMonitor = new StaticOptionsMonitor<AgentOptions>(new AgentOptions
        {
            Enabled = true,
            RelayUrl = relayWsUri.ToString(),
            SiteId = "site-a",
            Token = "site-a-secret",
            AllowedTargets = [$"127.0.0.1:{echoPort}"],
            HeartbeatInterval = TimeSpan.FromSeconds(5),
            HeartbeatTimeout = TimeSpan.FromSeconds(5)
        });
        var agent = new AgentWorker(agentMonitor, NullLogger<AgentWorker>.Instance);
        await agent.StartAsync(cts.Token);

        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (registry.OnlineAgentCount < 1 && DateTime.UtcNow < deadline)
                await Task.Delay(50, cts.Token);
            Assert.Equal(1, registry.OnlineAgentCount);

            var client = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "site-a",
                User = "user-a",
                Token = "user-a-secret",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{echoPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var localEp = client.Listen();
            var runTask = client.RunAsync(cts.Token);

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
            await using var stream = tcp.GetStream();
            var msg = Encoding.UTF8.GetBytes("hello-relay-fallback");
            await stream.WriteAsync(msg, cts.Token);
            var recv = new byte[msg.Length];
            await stream.ReadExactlyAsync(recv, cts.Token);
            Assert.Equal(msg, recv);

            cts.Cancel();
            try { await runTask; } catch (OperationCanceledException) { }
        }
        finally
        {
            await agent.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task FallbackProxy_ForwardsRequests_Returns502WhenDown_AndBlocksInvalidConfig()
    {
        // Invalid configurations rejected up front
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri(""));
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri("ftp://127.0.0.1:21"));
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri("http://user:pass@127.0.0.1:8080/"));
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri("http://127.0.0.1:8080/?a=1"));
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri("http://127.0.0.1:8080/#frag"));
        Assert.Throws<ArgumentException>(() => FallbackProxy.ParseAndValidateBaseUri("/relative/path"));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        // 1) Start decoy upstream server
        var upBuilder = WebApplication.CreateBuilder();
        upBuilder.Logging.ClearProviders();
        upBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var upstream = upBuilder.Build();
        upstream.Run(async ctx =>
        {
            ctx.Response.Headers["X-Decoy-Header"] = "real-site";
            await ctx.Response.WriteAsync($"path={ctx.Request.Path} query={ctx.Request.QueryString}");
        });
        await upstream.StartAsync(cts.Token);
        var upstreamBase = GetHttpBaseUri(upstream);

        // 2) Host FallbackProxy on a front app
        using var proxy = new FallbackProxy(upstreamBase.ToString(), NullLogger.Instance);
        Assert.Equal(upstreamBase.Port, proxy.BuildTargetUri("//evil.example/test", new QueryString("?k=1")).Port);
        Assert.Equal(upstreamBase.Host, proxy.BuildTargetUri("//evil.example/test", new QueryString("?k=1")).Host);

        var frontBuilder = WebApplication.CreateBuilder();
        frontBuilder.Logging.ClearProviders();
        frontBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var front = frontBuilder.Build();
        front.MapFallback("{*path}", ctx => proxy.ForwardAsync(ctx));
        await front.StartAsync(cts.Token);

        using var http = new HttpClient { BaseAddress = GetHttpBaseUri(front) };
        var okResp = await http.GetAsync("/api/v1/stream?foo=bar", cts.Token);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.Equal("real-site", okResp.Headers.GetValues("X-Decoy-Header").Single());
        Assert.Equal("path=/api/v1/stream query=?foo=bar", await okResp.Content.ReadAsStringAsync(cts.Token));

        var assetResp = await http.GetAsync("/assets/app.js?v=1", cts.Token);
        Assert.Equal(HttpStatusCode.OK, assetResp.StatusCode);
        Assert.Equal("path=/assets/app.js query=?v=1", await assetResp.Content.ReadAsStringAsync(cts.Token));

        // 3) Stop upstream → clean 502 with no exception details leaked
        await upstream.StopAsync(cts.Token);
        var downResp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal(HttpStatusCode.BadGateway, downResp.StatusCode);
        Assert.Equal("Bad Gateway", await downResp.Content.ReadAsStringAsync(cts.Token));
    }

    [Fact]
    public async Task VeilRelay_ExposeHealthEndpointFalse_HidesHealthAndFallsBack()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var decoyBuilder = WebApplication.CreateBuilder();
        decoyBuilder.Logging.ClearProviders();
        decoyBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var decoy = decoyBuilder.Build();
        decoy.Run(async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsync($"decoy-home:{ctx.Request.Path}");
        });
        await decoy.StartAsync(cts.Token);
        var decoyBase = GetHttpBaseUri(decoy);

        var relayBuilder = WebApplication.CreateBuilder();
        relayBuilder.Logging.ClearProviders();
        relayBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        relayBuilder.Services.AddVeilRelay(o =>
        {
            o.Path = "/api/v1/stream";
            o.ExposeHealthEndpoint = false;
            o.FallbackUrl = decoyBase.ToString();
            o.AdminToken = "";
        });

        await using var relayApp = relayBuilder.Build();
        var opts = relayApp.Services.GetRequiredService<IOptions<VeilRelayOptions>>().Value;
        using var fallbackProxy = new FallbackProxy(opts.FallbackUrl!, NullLogger.Instance);
        relayApp.UseWebSockets();
        relayApp.UseVeilRelay();
        if (opts.ExposeHealthEndpoint)
            relayApp.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
        if (!string.IsNullOrWhiteSpace(opts.AdminToken))
            relayApp.MapVeilRelayAdmin();
        relayApp.MapFallback(ctx => fallbackProxy.ForwardAsync(ctx));
        await relayApp.StartAsync(cts.Token);

        using var http = new HttpClient { BaseAddress = GetHttpBaseUri(relayApp) };
        var healthResp = await http.GetAsync("/health", cts.Token);
        Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
        var healthBody = await healthResp.Content.ReadAsStringAsync(cts.Token);
        Assert.Equal("decoy-home:/health", healthBody);
        Assert.DoesNotContain("healthy", healthBody);

        var streamResp = await http.GetAsync("/api/v1/stream", cts.Token);
        Assert.Equal("decoy-home:/api/v1/stream", await streamResp.Content.ReadAsStringAsync(cts.Token));

        var adminResp = await http.GetAsync("/admin/sites", cts.Token);
        Assert.Equal("decoy-home:/admin/sites", await adminResp.Content.ReadAsStringAsync(cts.Token));
    }

    private static Uri GetHttpBaseUri(WebApplication app)
    {
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
        var http = new Uri(addresses.Addresses.First());
        return new Uri($"http://127.0.0.1:{http.Port}/");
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

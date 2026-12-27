using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Veil.Agent;
using Veil.Client;
using Veil.Server.Relay;
using Xunit;

namespace Veil.Tests;

public sealed partial class ReverseRelayTests
{
    [Fact]
    public void DirectModeIsOptIn()
    {
        var relay = new Uri("wss://relay.example.org/tunnel");
        Assert.False(Veil.Client.Core.QuicPath.CanAttempt(null, "test", relay, false));
        Assert.False(Veil.Client.Core.QuicPath.CanAttempt("127.0.0.1", "", relay, false));
        Assert.False(Veil.Client.Core.QuicPath.CanAttempt("127.0.0.1", "test", relay, true));
        Assert.False(Veil.Client.Core.QuicPath.CanAttempt("0.0.0.0", "test", relay, false));
    }

    [Theory]
    [InlineData("127.0.0.1", "127.0.0.1", true)]
    [InlineData("127.0.0.1", "127.0.0.2", false)]
    [InlineData(null, "127.0.0.1", false)]
    [InlineData("127.0.0.1", null, false)]
    [InlineData(null, null, true, true, true)]
    [InlineData(null, null, true, true, true, "ws")]
    [InlineData("127.0.0.1", "127.0.0.2", false, false, false, "ws")]
    [InlineData(null, null, false, true, false)]
    [InlineData(null, null, false, false, true)]
    [InlineData(null, null, false, false, false, "tcp")]
    [InlineData(null, null, false, false, false, "tls")]
    [InlineData(null, null, false, false, false, "quic")]
    [InlineData(null, null, true, true, true, "tcp")]
    [InlineData(null, null, false, false, false, "mixed")]
    [InlineData("127.0.0.1", "127.0.0.1", false, false, false, "ws", "relay-only")]
    [InlineData("127.0.0.1", "127.0.0.2", false, false, false, "tcp", "direct-only")]
    [InlineData(null, null, true, true, true, "ws", "direct-only")]
    [InlineData(null, null, true, true, true, "tls", "prefer-direct")]
    [InlineData(null, null, true, true, true, "ws", "auto", true)]
    public async Task RealPairChoosesDataPathAndHonorsRevocation(string? bind, string? remote, bool direct,
        bool agentStun = false, bool clientStun = false, string scheme = "wss", string mode = "auto", bool background = false)
    {
        if (Environment.GetEnvironmentVariable("VEIL_REQUIRE_QUIC") == "1")
            Assert.True(Veil.Client.Core.QuicPath.Supported, "CI requires native QUIC");
        if (scheme == "quic" && !Veil.Client.Core.QuicPath.Supported) return;
        direct &= Veil.Client.Core.QuicPath.Supported;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;
        using var stun = StunTests.Local();
        var server = stun.Client.LocalEndPoint!.ToString();
        async Task ReflectAsync()
        {
            try { while (!ct.IsCancellationRequested) await StunTests.ReflectAsync(stun, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }
        var reflect = ReflectAsync();
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var cert = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), (string?)null);
        using var echo = new TcpEchoServer();
        var target = $"127.0.0.1:{echo.Start(ct)}";
        using var pem = new TempPem(cert, key);
        var native = new NativeRelayOptions { Certificate = pem.Cert, PrivateKey = pem.Key };
        const string dynamicPort = "127.0.0.1:0";
        if (scheme is "tcp" or "mixed") native.Tcp = dynamicPort;
        if (scheme == "tls") native.Tls = dynamicPort;
        if (scheme == "quic") native.Quic = dynamicPort;
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => { if (scheme == "wss") o.UseHttps(cert); }));
        builder.Services.AddVeilRelay(o =>
        {
            o.Native = native;
            o.Sites = [new() { Id = "lab", Token = "agent-test" }];
            o.Users = [new() { Name = "test", Token = "client-test", AllowedSites = ["lab"], AllowedTargets = [target] }];
        });
        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        await app.StartAsync(ct);
        var web = DirectModeTests.GetWsUri(app, "/api/v1/stream");
        var uri = new UriBuilder(web) { Scheme = scheme == "wss" ? "wss" : "ws" }.Uri;
        if (scheme is not ("ws" or "wss"))
        {
            var service = app.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>()
                .OfType<NativeRelayService>().Single();
            var transport = scheme == "mixed" ? "tcp" : scheme;
            await WaitUntilAsync(() => service.Endpoints.ContainsKey(transport), ct);
            uri = new Uri($"{transport}://{service.Endpoints[transport]}");
        }
        using var agent = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(new()
        {
            QuicStun = agentStun ? server : null, QuicListenAddress = bind, E2eToken = "paired-test", SiteId = "lab", Token = "agent-test", RelayUrl = (scheme == "mixed" ? web : uri).ToString(), AllowedTargets = [target], Insecure = scheme is "wss" or "tls" or "quic"
        }), app.Services.GetRequiredService<ILogger<AgentWorker>>());
        await agent.StartAsync(ct);
        if (scheme == "tls")
        {
            await using var invalid = new Veil.Client.Core.OutboundLink(false);
            await Assert.ThrowsAnyAsync<System.Security.Authentication.AuthenticationException>(
                () => invalid.ConnectAsync(uri, ct));
        }
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        await WaitUntilAsync(() => registry.OnlineAgentCount == 1, ct);
        if (scheme == "tcp" && !agentStun && mode == "auto")
        {
            var unauthorized = new TunnelClient(new ClientOptions
            {
                Server = uri, Site = "lab", User = "test", Token = "wrong", E2eToken = "paired-test",
                Local = "127.0.0.1:0", Remote = target, Reconnect = false
            }, new Log(Veil.Client.LogLevel.Info));
            Assert.False((await unauthorized.ProbeAsync(ct)).Ok);
            Assert.Equal(0, registry.ActiveSessionCount);
            Assert.Equal(0, echo.Accepted);
        }
        var client = new TunnelClient(new ClientOptions
        {
            Mode = RoutePlanner.Parse(mode), ProbeIntervalSeconds = background ? 60 : 0,
            QuicStun = clientStun ? server : null, QuicAddress = remote, E2eToken = "paired-test", Server = uri, Site = "lab", User = "test", Token = "client-test", Local = "127.0.0.1:0",
            Remote = target, Insecure = scheme is "wss" or "tls" or "quic", Reconnect = false
        }, new Log(Veil.Client.LogLevel.Info));
        var endpoint = client.Listen();
        var run = client.RunAsync(ct);
        try
        {
            if (background && direct)
            {
                await WaitUntilAsync(() => client.DirectReady && registry.ActiveSessionCount == 0, ct);
                Assert.Equal(0, echo.Accepted);
            }
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint, ct);
            var stream = tcp.GetStream();
            if (mode == "direct-only" && !direct)
            {
                try { Assert.Equal(0, await stream.ReadAsync(new byte[1], ct)); }
                catch (IOException) { }
                Assert.Equal(0, echo.Accepted);
                return;
            }
            await AssertEchoAsync(stream, RandomNumberGenerator.GetBytes(4096), ct);
            var before = registry.ActiveRelayBytes;
            Assert.Equal(1, registry.ActiveSessionCount);
            for (int i = 0; i < 8; i++)
                await AssertEchoAsync(stream, RandomNumberGenerator.GetBytes(32 * 1024), ct);
            var delta = registry.ActiveRelayBytes - before;
            if (direct) Assert.InRange(delta, 0, 128);
            else Assert.True(delta >= 512 * 1024, $"Expected relay forwarding, got {delta}");
            if (scheme == "quic")
            {
                using (var second = new TcpClient())
                {
                    await second.ConnectAsync(endpoint, ct);
                    await AssertEchoAsync(second.GetStream(), RandomNumberGenerator.GetBytes(8192), ct);
                    Assert.Equal(2, Veil.Client.Core.QuicRelay.ActiveStreams(uri, true));
                    Assert.Equal(2, registry.ActiveSessionCount);
                }
                await AssertEchoAsync(stream, RandomNumberGenerator.GetBytes(1024), ct);
            }
            if (Environment.GetEnvironmentVariable("VEIL_BENCHMARK") is { Length: > 0 } output &&
                mode == "auto" && !background && (direct || (!agentStun && !clientStun && bind == null && remote == null)))
            {
                await MeasureEchoAsync(stream, output, $"{scheme}/{(direct ? clientStun ? "punched" : "direct" : "relay")}", ct);
            }
            registry.ReconcileConfig(new VeilRelayOptions
            {
                Sites = [new() { Id = "lab", Token = "agent-test" }], Users = []
            });
            await WaitUntilAsync(() => registry.ActiveSessionCount == 0, ct);
            using var closed = CancellationTokenSource.CreateLinkedTokenSource(ct);
            closed.CancelAfter(TimeSpan.FromSeconds(5));
            try { Assert.Equal(0, await stream.ReadAsync(new byte[1], closed.Token)); }
            catch (IOException) { /* TCP reset also signals termination */ }
        }
        finally
        {
            cts.Cancel();
            await reflect;
            try { await run; } catch (OperationCanceledException) { }
            await agent.StopAsync(CancellationToken.None);
        }
    }

    private static async Task MeasureEchoAsync(NetworkStream stream, string output, string kind, CancellationToken ct)
    {
        var timer = new System.Diagnostics.Stopwatch();
        var packet = RandomNumberGenerator.GetBytes(32);
        var read = new byte[32];
        var latency = new List<double>();
        for (int i = 0; i < 25; i++)
        {
            timer.Restart();
            await stream.WriteAsync(packet, ct);
            await stream.ReadExactlyAsync(read, ct);
            latency.Add(timer.Elapsed.TotalMilliseconds);
            Assert.Equal(packet, read);
        }
        latency.Sort();
        var payload = RandomNumberGenerator.GetBytes(4 * 1024 * 1024);
        var received = new byte[payload.Length];
        timer.Restart();
        var write = stream.WriteAsync(payload.AsMemory(), ct).AsTask();
        await stream.ReadExactlyAsync(received, ct);
        await write;
        timer.Stop();
        Assert.Equal(payload, received);
        var row = FormattableString.Invariant($"BENCH {kind} p50={latency[12]:F3}ms p95={latency[23]:F3}ms echo={4 / timer.Elapsed.TotalSeconds:F2}MiB/s");
        await File.AppendAllTextAsync(output, row + Environment.NewLine, ct);
    }

    private sealed class TempPem : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory();
        public string Cert => Path.Combine(_dir.FullName, "cert.pem");
        public string Key => Path.Combine(_dir.FullName, "key.pem");
        public TempPem(X509Certificate2 cert, RSA key)
        {
            File.WriteAllText(Cert, cert.ExportCertificatePem());
            File.WriteAllText(Key, key.ExportPkcs8PrivateKeyPem());
        }
        public void Dispose() => _dir.Delete(true);
    }
}

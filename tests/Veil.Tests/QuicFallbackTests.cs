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
    public async Task RealWssPairChoosesDataPathAndHonorsRevocation(string? bind, string? remote, bool direct,
        bool agentStun = false, bool clientStun = false, string scheme = "wss")
    {
        if (Environment.GetEnvironmentVariable("VEIL_REQUIRE_QUIC") == "1")
            Assert.True(Veil.Client.Core.QuicPath.Supported, "CI requires native QUIC");
        direct &= Veil.Client.Core.QuicPath.Supported;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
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
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var echo = new TcpEchoServer();
        var target = $"127.0.0.1:{echo.Start(ct)}";
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => { if (scheme == "wss") o.UseHttps(cert); }));
        builder.Services.AddVeilRelay(o =>
        {
            o.Sites = [new() { Id = "lab", Token = "agent-test" }];
            o.Users = [new() { Name = "test", Token = "client-test", AllowedSites = ["lab"], AllowedTargets = [target] }];
        });
        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        await app.StartAsync(ct);
        var uri = new UriBuilder(DirectModeTests.GetWsUri(app, "/api/v1/stream")) { Scheme = scheme }.Uri;
        using var agent = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(new()
        {
            QuicStun = agentStun ? server : null, QuicListenAddress = bind, E2eToken = "paired-test", SiteId = "lab", Token = "agent-test", RelayUrl = uri.ToString(), AllowedTargets = [target], Insecure = scheme == "wss"
        }), app.Services.GetRequiredService<ILogger<AgentWorker>>());
        await agent.StartAsync(ct);
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        await WaitUntilAsync(() => registry.OnlineAgentCount == 1, ct);
        var client = new TunnelClient(new ClientOptions
        {
            QuicStun = clientStun ? server : null, QuicAddress = remote, E2eToken = "paired-test", Server = uri, Site = "lab", User = "test", Token = "client-test", Local = "127.0.0.1:0",
            Remote = target, Insecure = scheme == "wss", Reconnect = false
        }, new Log(Veil.Client.LogLevel.Info));
        var endpoint = client.Listen();
        var run = client.RunAsync(ct);
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint, ct);
            var stream = tcp.GetStream();
            await AssertEchoAsync(stream, RandomNumberGenerator.GetBytes(4096), ct);
            var before = registry.ActiveRelayBytes;
            Assert.Equal(1, registry.ActiveSessionCount);
            for (int i = 0; i < 8; i++)
                await AssertEchoAsync(stream, RandomNumberGenerator.GetBytes(32 * 1024), ct);
            var delta = registry.ActiveRelayBytes - before;
            if (direct) Assert.InRange(delta, 0, 128);
            else Assert.True(delta >= 512 * 1024, $"Expected WSS forwarding, got {delta}");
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
}

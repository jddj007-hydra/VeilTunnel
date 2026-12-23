using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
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

// Executable design for #7. No capability is advertised by shipping clients.
public sealed partial class ReverseRelayTests
{
    private static async Task<bool> TryDirectAsync(bool negotiated, Func<CancellationToken, Task<bool>> attempt,
        TimeSpan budget, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!negotiated) return false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(budget);
        try
        {
            var result = await attempt(timeout.Token).WaitAsync(timeout.Token);
            ct.ThrowIfCancellationRequested();
            return result && !timeout.IsCancellationRequested;
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    [Fact]
    public async Task LegacySkipsAttemptAndAuthorizationFailureCannotDowngrade()
    {
        var budget = TimeSpan.FromSeconds(1);
        Assert.False(await TryDirectAsync(false, _ => throw new InvalidOperationException(), budget, default));
        await Assert.ThrowsAsync<AuthenticationException>(() =>
            TryDirectAsync(true, _ => throw new AuthenticationException(), budget, default));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            TryDirectAsync(true, _ => Task.FromResult(false), budget, new CancellationToken(true)));
    }

    [Fact]
    public async Task SimulatedDirectDeadlineFallsBackToRealWssEcho()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = cts.Token;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var echo = new TcpEchoServer();
        var target = $"127.0.0.1:{echo.Start(ct)}";
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => o.UseHttps(cert)));
        builder.Services.AddVeilRelay(o =>
        {
            o.Sites = [new() { Id = "lab", Token = "agent-test" }];
            o.Users = [new() { Name = "test", Token = "client-test", AllowedSites = ["lab"], AllowedTargets = [target] }];
        });
        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        await app.StartAsync(ct);
        var uri = new UriBuilder(DirectModeTests.GetWsUri(app, "/api/v1/stream")) { Scheme = "wss" }.Uri;
        using var agent = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(new()
        {
            SiteId = "lab", Token = "agent-test", RelayUrl = uri.ToString(), AllowedTargets = [target], Insecure = true
        }), app.Services.GetRequiredService<ILogger<AgentWorker>>());
        await agent.StartAsync(ct);
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        await WaitUntilAsync(() => registry.OnlineAgentCount == 1, ct);
        var direct = await TryDirectAsync(true, async deadline =>
        {
            await Task.Delay(Timeout.Infinite, deadline);
            return true;
        }, TimeSpan.FromMilliseconds(100), ct);
        Assert.False(direct);
        var client = new TunnelClient(new ClientOptions
        {
            Server = uri, Site = "lab", User = "test", Token = "client-test", Local = "127.0.0.1:0",
            Remote = target, Insecure = true, Reconnect = false
        }, new Log(Veil.Client.LogLevel.Error));
        var endpoint = client.Listen();
        var run = client.RunAsync(ct);
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint, ct);
            await AssertEchoAsync(tcp.GetStream(), RandomNumberGenerator.GetBytes(4096), ct);
        }
        finally
        {
            cts.Cancel();
            try { await run; } catch (OperationCanceledException) { }
            await agent.StopAsync(CancellationToken.None);
        }
    }
}

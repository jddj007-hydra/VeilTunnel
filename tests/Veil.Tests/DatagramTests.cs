using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Veil.Agent;
using Veil.Client;
using Veil.Server.Relay;
using Xunit;
using Target = Veil.Client.Core.TargetMatcher;

namespace Veil.Tests;

public sealed partial class ReverseRelayTests
{
    [Fact]
    public void DatagramTargetsNeedExactPermission()
    {
        const string target = "udp://127.0.0.1:12345";
        Assert.False(Target.IsAllowed(target, ["*", "127.0.0.1:12345", "*:12345"], true));
        Assert.False(Target.IsAllowed("127.0.0.1:12345", [target], false));
        Assert.False(Target.IsAllowed("udp://127.0.0.1:12346", [target], false));
        Assert.True(Target.IsAllowed(target, [target], false));
        Assert.False(Target.TryUdp("udp://224.0.0.1:12345", out _));
        Assert.False(Target.TryUdp("udp://example.com:12345", out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DatagramFlowsKeepSourceBoundaryAndRevoke(bool direct)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        using var echo = StunTests.Local();
        var target = $"udp://{echo.Client.LocalEndPoint}";
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        builder.Services.AddVeilRelay(o =>
        {
            o.Sites = [new() { Id = "lab", Token = "agent", AllowedTargets = [target] }];
            o.Users = [new() { Name = "test", Token = "client", AllowedSites = ["lab"], AllowedTargets = [target] }];
        });
        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        await app.StartAsync(ct);
        var uri = DirectModeTests.GetWsUri(app, "/api/v1/stream");
        var address = direct ? "127.0.0.1" : null;
        using var agent = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(new()
        {
            SiteId = "lab", Token = "agent", E2eToken = "separate", AllowedTargets = [target],
            RelayUrl = uri.ToString(), QuicListenAddress = address
        }), app.Services.GetRequiredService<ILogger<AgentWorker>>());
        await agent.StartAsync(ct);
        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        await WaitUntilAsync(() => registry.OnlineAgentCount == 1, ct);
        var client = new TunnelClient(new ClientOptions
        {
            Server = uri, Site = "lab", User = "test", Token = "client", E2eToken = "separate",
            Local = "127.0.0.1:0", Remote = target, QuicAddress = address
        }, new Log(Veil.Client.LogLevel.Info));
        var endpoint = client.Listen();
        var run = client.RunAsync(ct);
        using var a = StunTests.Local();
        using var b = StunTests.Local();
        try
        {
            async Task<IPEndPoint> Exchange(UdpClient source, int length)
            {
                var payload = RandomNumberGenerator.GetBytes(length);
                await source.SendAsync(payload, endpoint, ct);
                var packet = await echo.ReceiveAsync(ct);
                Assert.Equal(payload, packet.Buffer);
                await echo.SendAsync(packet.Buffer, packet.RemoteEndPoint, ct);
                Assert.Equal(payload, (await source.ReceiveAsync(ct)).Buffer);
                return packet.RemoteEndPoint;
            }

            var first = await Exchange(a, 16);
            var second = await Exchange(b, 1100);
            Assert.NotEqual(first, second);
            var before = registry.ActiveRelayBytes;
            Assert.Equal(first, await Exchange(a, 0));
            Assert.Equal(second, await Exchange(b, 48000));
            if (direct && Veil.Client.Core.QuicPath.Supported) Assert.InRange(registry.ActiveRelayBytes - before, 0, 128);
            else Assert.True(registry.ActiveRelayBytes - before >= 96000);
            registry.ReconcileConfig(new VeilRelayOptions
            {
                Sites = [new() { Id = "lab", Token = "agent" }],
                Users = [new() { Name = "test", Token = "client", AllowedSites = ["lab"], AllowedTargets = ["*"] }]
            });
            await WaitUntilAsync(() => client.ActiveConnections == 0 && registry.ActiveSessionCount == 0, ct);
        }
        finally
        {
            timeout.Cancel();
            await run;
            await agent.StopAsync(CancellationToken.None);
        }
    }
}

using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Veil.Client;
using Veil.Server;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;

namespace Veil.Tests;

/// <summary>
/// Regression tests verifying Mode A/B/C direct tunnels remain 100% wire-compatible.
/// </summary>
public sealed class DirectModeTests
{
    [Fact]
    public async Task DirectTunnel_ProbeAndEchoPayloadWork()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        // 1) Mock local TCP echo server
        using var echo = new TcpEchoServer();
        var echoPort = echo.Start(cts.Token);

        // 2) Direct Veil.Server (Mode A/B)
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddVeil(o =>
        {
            o.Path = "/api/v1/stream";
            o.Token = "direct-secret-xyz";
            o.AllowedTargets = [$"127.0.0.1:{echoPort}"];
        });

        await using var app = builder.Build();
        app.UseWebSockets();
        app.UseVeil();
        await app.StartAsync(cts.Token);

        var serverUri = GetWsUri(app, "/api/v1/stream");

        // 3) Bad token probe fails
        var badClient = new TunnelClient(new ClientOptions
        {
            Server = serverUri,
            Token = "wrong-secret",
            Local = "127.0.0.1:0",
            Remote = $"127.0.0.1:{echoPort}",
            Reconnect = false
        }, new Log(ClientLogLevel.Error));

        var badProbe = await badClient.ProbeAsync(cts.Token);
        Assert.False(badProbe.Ok);

        // 4) Valid token probe + live TCP echo succeeds
        var client = new TunnelClient(new ClientOptions
        {
            Server = serverUri,
            Token = "direct-secret-xyz",
            Local = "127.0.0.1:0",
            Remote = $"127.0.0.1:{echoPort}",
            Reconnect = false
        }, new Log(ClientLogLevel.Error));

        var probe = await client.ProbeAsync(cts.Token);
        Assert.True(probe.Ok, probe.Error);

        var localEp = client.Listen();
        var runTask = client.RunAsync(cts.Token);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
        await using var stream = tcp.GetStream();

        var msg = Encoding.UTF8.GetBytes("hello-direct-veil-tunnel");
        await stream.WriteAsync(msg, cts.Token);
        var recv = new byte[msg.Length];
        await stream.ReadExactlyAsync(recv, cts.Token);
        Assert.Equal(msg, recv);

        cts.Cancel();
        try { await runTask; } catch (OperationCanceledException) { }
    }

    internal static Uri GetWsUri(WebApplication app, string path)
    {
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
        var http = new Uri(addresses.Addresses.First());
        return new Uri($"ws://127.0.0.1:{http.Port}{path}");
    }
}

internal sealed class TcpEchoServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private Task? _acceptLoop;

    private int _accepted;
    public int Accepted => Volatile.Read(ref _accepted);
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public int Start(CancellationToken ct)
    {
        _listener.Start();
        _acceptLoop = Task.Run(() => AcceptLoopAsync(ct), CancellationToken.None);
        return Port;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                Interlocked.Increment(ref _accepted);
                _ = Task.Run(() => EchoClientAsync(client, ct), CancellationToken.None);
            }
        }
        catch { /* stopped */ }
    }

    private static async Task EchoClientAsync(TcpClient client, CancellationToken ct)
    {
        using var owned = client;
        try
        {
            client.NoDelay = true;
            await using var s = client.GetStream();
            var buf = new byte[32 * 1024];
            while (!ct.IsCancellationRequested)
            {
                var n = await s.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n == 0) break;
                await s.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                await s.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch { /* closed */ }
    }

    public void Dispose()
    {
        try { _listener.Stop(); } catch { }
    }
}

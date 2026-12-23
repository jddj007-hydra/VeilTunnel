using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Agent;
using Veil.Client;
using Veil.Core;
using Veil.Server.Relay;
using Xunit;
using ClientLogLevel = Veil.Client.LogLevel;

namespace Veil.Tests;

/// <summary>
/// Full end-to-end integration tests for Mode D (Reverse Relay):
///   TCP app → Veil.Client → Kestrel Veil.Relay ← outbound Veil.Agent → mock TCP server (RDP/SSH).
/// </summary>
public sealed partial class ReverseRelayTests
{
    [Fact]
    public async Task EndToEnd_RdpAndSshAclIsolation_LargeBurstPayload_AndAdminStatus()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        // Simulate customer server local services: RDP (mock port 1) and SSH (mock port 2) + unlisted port 3
        using var mockRdp = new TcpEchoServer();
        using var mockSsh = new TcpEchoServer();
        using var mockSecret = new TcpEchoServer();
        var rdpPort = mockRdp.Start(cts.Token);
        var sshPort = mockSsh.Start(cts.Token);
        var secretPort = mockSecret.Start(cts.Token);

        var relayOptions = new VeilRelayOptions
        {
            Path = "/api/v1/stream",
            AdminPath = "/admin/sites",
            AdminToken = "admin-api-token-999",
            Sites =
            [
                new RelaySiteOptions { Id = "zhihui-01", DisplayName = "知汇展厅", Token = "agent-secret-01", Enabled = true },
                new RelaySiteOptions { Id = "site-offline", DisplayName = "离线展厅", Token = "agent-secret-02", Enabled = true }
            ],
            Users =
            [
                new RelayUserOptions
                {
                    Name = "admin",
                    Token = "admin-tok",
                    Enabled = true,
                    AllowedSites = ["*"],
                    AllowedTargets = ["*"]
                },
                new RelayUserOptions
                {
                    Name = "ops",
                    Token = "ops-tok",
                    Enabled = true,
                    AllowedSites = ["zhihui-01"],
                    AllowedTargets = [$"127.0.0.1:{rdpPort}", $"127.0.0.1:{sshPort}"]
                },
                new RelayUserOptions
                {
                    Name = "customer-01",
                    Token = "cust-tok",
                    Enabled = true,
                    AllowedSites = ["zhihui-01"],
                    AllowedTargets = [$"127.0.0.1:{rdpPort}"]
                }
            ]
        };

        await using var relay = await StartRelayAsync(relayOptions, cts.Token);
        var relayWsUri = DirectModeTests.GetWsUri(relay.App, "/api/v1/stream");
        var relayHttpBase = new Uri($"http://127.0.0.1:{relayWsUri.Port}");

        // Start outbound Veil.Agent for zhihui-01 (allows ONLY rdpPort and sshPort locally, NOT secretPort)
        var agentMonitor = new MutableOptionsMonitor<AgentOptions>(new AgentOptions
        {
            Enabled = true,
            RelayUrl = relayWsUri.ToString(),
            SiteId = "zhihui-01",
            Token = "agent-secret-01",
            AllowedTargets = [$"127.0.0.1:{rdpPort}", $"127.0.0.1:{sshPort}"],
            Hostname = "ZHIHUI-SERVER-01",
            HeartbeatInterval = TimeSpan.FromSeconds(5),
            HeartbeatTimeout = TimeSpan.FromSeconds(5)
        });

        var agent = new AgentWorker(agentMonitor, LoggerFactory.Create(_ => { }).CreateLogger<AgentWorker>());
        await agent.StartAsync(cts.Token);

        try
        {
            await WaitUntilAsync(() => relay.Registry.OnlineAgentCount == 1, cts.Token);

            // 1) Admin status API enforces Bearer token and never leaks secrets
            using var http = new HttpClient { BaseAddress = relayHttpBase };
            var unauth = await http.GetAsync("/admin/sites", cts.Token);
            Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

            using var adminReq = new HttpRequestMessage(HttpMethod.Get, "/admin/sites");
            adminReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "admin-api-token-999");
            var adminResp = await http.SendAsync(adminReq, cts.Token);
            Assert.Equal(HttpStatusCode.OK, adminResp.StatusCode);
            var adminJson = await adminResp.Content.ReadAsStringAsync(cts.Token);
            Assert.Contains("zhihui-01", adminJson);
            Assert.Contains("ZHIHUI-SERVER-01", adminJson);
            Assert.DoesNotContain("agent-secret-01", adminJson);
            Assert.DoesNotContain("admin-tok", adminJson);

            // 2) Customer can reach RDP port and pump a 512KB binary burst (multi-frame RDP simulation)
            var custRdpClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "zhihui-01",
                User = "customer-01",
                Token = "cust-tok",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{rdpPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var custProbe = await custRdpClient.ProbeAsync(cts.Token);
            Assert.True(custProbe.Ok, custProbe.Error);

            var localEp = custRdpClient.Listen();
            var clientRun = custRdpClient.RunAsync(cts.Token);

            // 4 concurrent connections with 128KB each = 512KB total
            var parallelTasks = Enumerable.Range(0, 4).Select(async idx =>
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(localEp.Address, localEp.Port, cts.Token);
                await using var stream = tcp.GetStream();

                var payload = RandomNumberGenerator.GetBytes(128 * 1024);
                var writeTask = stream.WriteAsync(payload, cts.Token).AsTask();
                var received = new byte[payload.Length];
                await stream.ReadExactlyAsync(received, cts.Token);
                await writeTask;
                Assert.Equal(payload, received);
            });
            await Task.WhenAll(parallelTasks);

            // 3) Customer CANNOT reach SSH port (Relay User ACL)
            var custSshClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "zhihui-01",
                User = "customer-01",
                Token = "cust-tok",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{sshPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var custSshProbe = await custSshClient.ProbeAsync(cts.Token);
            Assert.False(custSshProbe.Ok);
            Assert.Contains("not allowed", custSshProbe.Error, StringComparison.OrdinalIgnoreCase);

            // 4) Ops CAN reach SSH port
            var opsSshClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "zhihui-01",
                User = "ops",
                Token = "ops-tok",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{sshPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var opsSshProbe = await opsSshClient.ProbeAsync(cts.Token);
            Assert.True(opsSshProbe.Ok, opsSshProbe.Error);

            // 5) Admin has "*" on Relay, but Agent's local allowlist blocks unlisted secretPort immediately!
            var adminForbidden = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "zhihui-01",
                User = "admin",
                Token = "admin-tok",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{secretPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var adminForbiddenProbe = await adminForbidden.ProbeAsync(cts.Token);
            Assert.False(adminForbiddenProbe.Ok);
            Assert.Contains("not allowed by agent", adminForbiddenProbe.Error, StringComparison.OrdinalIgnoreCase);

            // 6) Offline site gives crystal-clear offline message
            var offlineClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "site-offline",
                User = "admin",
                Token = "admin-tok",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{rdpPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var offlineProbe = await offlineClient.ProbeAsync(cts.Token);
            Assert.False(offlineProbe.Ok);
            Assert.Contains("offline", offlineProbe.Error, StringComparison.OrdinalIgnoreCase);

            cts.Cancel();
            try { await clientRun; } catch (OperationCanceledException) { }
        }
        finally
        {
            await agent.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Security_TargetSwapInsideE2eOpen_IsBlockedByAgent()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        using var mockRdp = new TcpEchoServer();
        using var mockSsh = new TcpEchoServer();
        var rdpPort = mockRdp.Start(cts.Token);
        var sshPort = mockSsh.Start(cts.Token);

        var relayOptions = new VeilRelayOptions
        {
            Sites = [new RelaySiteOptions { Id = "site-01", Token = "agent-tok", Enabled = true }],
            Users =
            [
                new RelayUserOptions
                {
                    Name = "customer",
                    Token = "cust-tok",
                    Enabled = true,
                    AllowedSites = ["site-01"],
                    AllowedTargets = [$"127.0.0.1:{rdpPort}"] // ONLY RDP allowed!
                }
            ]
        };

        await using var relay = await StartRelayAsync(relayOptions, cts.Token);
        var relayWsUri = DirectModeTests.GetWsUri(relay.App, "/api/v1/stream");

        var agentMonitor = new MutableOptionsMonitor<AgentOptions>(new AgentOptions
        {
            Enabled = true,
            RelayUrl = relayWsUri.ToString(),
            SiteId = "site-01",
            Token = "agent-tok",
            // Agent allows BOTH RDP and SSH locally (so admin can SSH)
            AllowedTargets = [$"127.0.0.1:{rdpPort}", $"127.0.0.1:{sshPort}"]
        });

        var agent = new AgentWorker(agentMonitor, LoggerFactory.Create(_ => { }).CreateLogger<AgentWorker>());
        await agent.StartAsync(cts.Token);

        try
        {
            await WaitUntilAsync(() => relay.Registry.OnlineAgentCount == 1, cts.Token);

            // Craft a malicious client: requests allowed RDP on Relay, then asks for SSH inside E2E Open!
            using var ws = new ClientWebSocket();
            await ws.ConnectAsync(relayWsUri, cts.Token);

            var relayCrypto = await VeilCrypto.ClientHandshakeAsync(
                (buf, c) => WsFrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                (mem, c) => ws.SendAsync(mem, WebSocketMessageType.Binary, true, c).AsTask(),
                string.Empty,
                VeilCrypto.RelayHkdfInfo,
                cts.Token);

            using (var ch = new SealedWsChannel(ws, relayCrypto))
            {
                var rdpTarget = $"127.0.0.1:{rdpPort}";
                var proof = RelayProtocol.ComputeClientProof("cust-tok", "customer", "site-01", rdpTarget, ch.TranscriptHash);
                await ch.SendSealedAsync(
                    RelayProtocol.EncodeJsonFrame(RelayProtocol.MsgClientConnect, new RelayProtocol.ClientConnectRequest
                    {
                        User = "customer",
                        Site = "site-01",
                        Target = rdpTarget,
                        Proof = proof
                    }),
                    cts.Token);

                var statusBuf = new byte[4096];
                var n = await ch.ReceiveSealedAsync(statusBuf, cts.Token);
                Assert.True(RelayProtocol.TryDecodeStatus(statusBuf.AsSpan(0, n), out var s, out _) && s == RelayProtocol.StatusOk);
            }

            // Now paired with Agent — try swapping target to sshPort in E2E Open!
            using var e2e = await VeilCrypto.ClientHandshakeAsync(
                (buf, c) => WsFrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                (mem, c) => ws.SendAsync(mem, WebSocketMessageType.Binary, true, c).AsTask(),
                string.Empty,
                VeilCrypto.DirectHkdfInfo,
                cts.Token);

            var evilOpen = e2e.Seal(RelayProtocol.EncodeOpen($"127.0.0.1:{sshPort}"));
            await ws.SendAsync(evilOpen, WebSocketMessageType.Binary, true, cts.Token);

            var sealedBuf = new byte[4096];
            var plainBuf = new byte[4096];
            var res = await WsFrameIo.ReceiveFullMessageAsync(ws, sealedBuf, cts.Token);
            Assert.Equal(WebSocketMessageType.Binary, res.MessageType);
            var ptLen = e2e.Open(sealedBuf.AsSpan(0, res.Count), plainBuf);
            Assert.True(RelayProtocol.TryDecodeStatus(plainBuf.AsSpan(0, ptLen), out var agentStatus, out var agentMsg));
            Assert.Equal(RelayProtocol.StatusForbidden, agentStatus);
            Assert.Contains("not allowed", agentMsg, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            await agent.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task ZeroTrustE2eToken_HotReloadRevocation_AndAgentSupersede()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));

        using var mockRdp = new TcpEchoServer();
        var rdpPort = mockRdp.Start(cts.Token);

        var relayOptions = new VeilRelayOptions
        {
            Sites = [new RelaySiteOptions { Id = "site-01", Token = "agent-tok", Enabled = true }],
            Users =
            [
                new RelayUserOptions
                {
                    Name = "cust",
                    Token = "cust-tok",
                    Enabled = true,
                    AllowedSites = ["site-01"],
                    AllowedTargets = [$"127.0.0.1:{rdpPort}"]
                },
                new RelayUserOptions
                {
                    Name = "ops",
                    Token = "ops-tok",
                    Enabled = true,
                    AllowedSites = ["site-01"],
                    AllowedTargets = [$"127.0.0.1:{rdpPort}"]
                }
            ]
        };

        await using var relay = await StartRelayAsync(relayOptions, cts.Token);
        var relayWsUri = DirectModeTests.GetWsUri(relay.App, "/api/v1/stream");

        var agentOpts = new AgentOptions
        {
            Enabled = true,
            RelayUrl = relayWsUri.ToString(),
            SiteId = "site-01",
            Token = "agent-tok",
            E2eToken = "zero-trust-e2e-key",
            AllowedTargets = [$"127.0.0.1:{rdpPort}"]
        };

        var agent1 = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(agentOpts), LoggerFactory.Create(_ => { }).CreateLogger<AgentWorker>());
        await agent1.StartAsync(cts.Token);

        try
        {
            await WaitUntilAsync(() => relay.Registry.OnlineAgentCount == 1, cts.Token);

            // Wrong E2eToken fails even with valid Relay user token
            var wrongE2e = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "site-01",
                User = "cust",
                Token = "cust-tok",
                E2eToken = "wrong-e2e",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{rdpPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));

            var wrongProbe = await wrongE2e.ProbeAsync(cts.Token);
            Assert.False(wrongProbe.Ok);

            // Start both cust and ops live tunnels with matching E2eToken
            var custClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "site-01",
                User = "cust",
                Token = "cust-tok",
                E2eToken = "zero-trust-e2e-key",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{rdpPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));
            var custEp = custClient.Listen();
            var custRun = custClient.RunAsync(cts.Token);

            var opsClient = new TunnelClient(new ClientOptions
            {
                Server = relayWsUri,
                Site = "site-01",
                User = "ops",
                Token = "ops-tok",
                E2eToken = "zero-trust-e2e-key",
                Local = "127.0.0.1:0",
                Remote = $"127.0.0.1:{rdpPort}",
                Reconnect = false
            }, new Log(ClientLogLevel.Error));
            var opsEp = opsClient.Listen();
            var opsRun = opsClient.RunAsync(cts.Token);

            using var custTcp = new TcpClient();
            await custTcp.ConnectAsync(custEp.Address, custEp.Port, cts.Token);
            await using var custStream = custTcp.GetStream();

            using var opsTcp = new TcpClient();
            await opsTcp.ConnectAsync(opsEp.Address, opsEp.Port, cts.Token);
            await using var opsStream = opsTcp.GetStream();

            // Verify both active sessions work
            await AssertEchoAsync(custStream, "cust-before"u8.ToArray(), cts.Token);
            await AssertEchoAsync(opsStream, "ops-before"u8.ToArray(), cts.Token);

            // Hot-reload Relay config: disable "cust" while leaving "ops" enabled!
            relay.OptionsMonitor.Update(new VeilRelayOptions
            {
                Sites = relayOptions.Sites,
                Users =
                [
                    new RelayUserOptions
                    {
                        Name = "cust",
                        Token = "cust-tok",
                        Enabled = false,
                        AllowedSites = ["site-01"],
                        AllowedTargets = [$"127.0.0.1:{rdpPort}"]
                    },
                    relayOptions.Users[1]
                ]
            });

            // cust's live TCP session must close promptly!
            var readBuf = new byte[16];
            using var closeWait = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            closeWait.CancelAfter(TimeSpan.FromSeconds(5));
            var closed = false;
            try
            {
                var n = await custStream.ReadAsync(readBuf, closeWait.Token);
                closed = n == 0;
            }
            catch (IOException)
            {
                closed = true;
            }
            Assert.True(closed, "Revoked user's active session should be evicted on config reload");

            // ops's live session MUST remain unaffected!
            await AssertEchoAsync(opsStream, "ops-still-alive"u8.ToArray(), cts.Token);

            // Simulate reconnecting second agent for same site-01 (supersedes agent1 cleanly)
            var agent2 = new AgentWorker(new MutableOptionsMonitor<AgentOptions>(agentOpts), LoggerFactory.Create(_ => { }).CreateLogger<AgentWorker>());
            await agent2.StartAsync(cts.Token);
            try
            {
                await Task.Delay(500, cts.Token);
                await agent1.StopAsync(CancellationToken.None);
                await Task.Delay(300, cts.Token);

                // site-01 must STILL be online via agent2!
                Assert.Equal(1, relay.Registry.OnlineAgentCount);
                var opsProbeAfter = await opsClient.ProbeAsync(cts.Token);
                Assert.True(opsProbeAfter.Ok, opsProbeAfter.Error);
            }
            finally
            {
                await agent2.StopAsync(CancellationToken.None);
            }

            cts.Cancel();
            try { await Task.WhenAll(custRun, opsRun); } catch (OperationCanceledException) { }
        }
        finally
        {
            await agent1.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void ClientConfig_ParsesRelayFieldsAndInheritsDefaults()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"veil-test-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tmp,
"""
{
  "default": "zhihui-rdp",
  "defaults": {
    "server": "wss://relay.example.com/api/v1/stream",
    "user": "ops-wang",
    "token": "ops-secret",
    "remote": "127.0.0.1:3389"
  },
  "nodes": {
    "zhihui-rdp": {
      "site": "zhihui-01",
      "local": 13389
    },
    "zhihui-ssh": {
      "site": "zhihui-01",
      "local": 2222,
      "remote": "127.0.0.1:22",
      "quicAddress": "10.221.0.2",
      "e2eToken": "zt-key"
    }
  }
}
""");
            var cfg = ConfigStore.Load(tmp);
            var rdp = ConfigStore.ToOptions(cfg.Resolve("zhihui-rdp"), new CliState());
            Assert.True(rdp.IsRelayMode);
            Assert.Equal("zhihui-01", rdp.Site);
            Assert.Equal("ops-wang", rdp.User);
            Assert.Equal("ops-secret", rdp.Token);
            Assert.Equal("127.0.0.1:3389", rdp.Remote);
            Assert.Equal("13389", rdp.Local);

            var ssh = ConfigStore.ToOptions(cfg.Resolve("zhihui-ssh"), new CliState());
            Assert.Equal("127.0.0.1:22", ssh.Remote);
            Assert.Equal("zt-key", ssh.E2eToken);
            Assert.Equal("10.221.0.2", ssh.QuicAddress);
            Assert.Null(rdp.QuicAddress);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    private static async Task AssertEchoAsync(NetworkStream stream, byte[] payload, CancellationToken ct)
    {
        await stream.WriteAsync(payload, ct);
        await stream.FlushAsync(ct);
        var buf = new byte[payload.Length];
        await stream.ReadExactlyAsync(buf, ct);
        Assert.Equal(payload, buf);
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (!predicate())
        {
            if (DateTimeOffset.UtcNow > deadline)
                throw new TimeoutException("Condition was not met in time.");
            await Task.Delay(50, ct);
        }
    }

    private static async Task<RelayTestHost> StartRelayAsync(VeilRelayOptions initial, CancellationToken ct)
    {
        var monitor = new MutableOptionsMonitor<VeilRelayOptions>(initial);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton<IOptionsMonitor<VeilRelayOptions>>(monitor);
        builder.Services.AddSingleton<IOptions<VeilRelayOptions>>(Options.Create(initial));
        builder.Services.AddSingleton<VeilRelayRegistry>();

        var app = builder.Build();
        app.UseWebSockets();
        app.UseVeilRelay();
        app.MapVeilRelayAdmin();
        await app.StartAsync(ct);

        var registry = app.Services.GetRequiredService<VeilRelayRegistry>();
        return new RelayTestHost(app, registry, monitor);
    }

    private sealed class RelayTestHost(
        WebApplication app,
        VeilRelayRegistry registry,
        MutableOptionsMonitor<VeilRelayOptions> monitor) : IAsyncDisposable
    {
        public WebApplication App { get; } = app;
        public VeilRelayRegistry Registry { get; } = registry;
        public MutableOptionsMonitor<VeilRelayOptions> OptionsMonitor { get; } = monitor;
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    private sealed class MutableOptionsMonitor<T>(T initial) : IOptionsMonitor<T>
    {
        private T _current = initial;
        private readonly List<Action<T, string?>> _listeners = [];

        public T CurrentValue => _current;
        public T Get(string? name) => _current;

        public void Update(T next)
        {
            _current = next;
            List<Action<T, string?>> snapshot;
            lock (_listeners)
                snapshot = [.. _listeners];
            foreach (var l in snapshot)
                l(next, Options.DefaultName);
        }

        public IDisposable OnChange(Action<T, string?> listener)
        {
            lock (_listeners)
                _listeners.Add(listener);
            return new Unsub(_listeners, listener);
        }

        private sealed class Unsub(List<Action<T, string?>> list, Action<T, string?> fn) : IDisposable
        {
            public void Dispose()
            {
                lock (list)
                    list.Remove(fn);
            }
        }
    }
}

using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;

namespace Veil.Agent;

/// <summary>
/// Long-lived background worker maintaining the outbound control WebSocket to Veil.Relay,
/// sending encrypted heartbeats, hot-reloading config changes, and dispatching incoming
/// Dial commands to <see cref="AgentDataSession"/>.
/// </summary>
public sealed class AgentWorker : BackgroundService
{
    private readonly IOptionsMonitor<AgentOptions> _optionsMonitor;
    private readonly ILogger<AgentWorker> _logger;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeSessions = new(StringComparer.Ordinal);
    private readonly object _sessionGate = new();

    private static readonly string AgentVersion =
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.3.0";

    public AgentWorker(IOptionsMonitor<AgentOptions> optionsMonitor, ILogger<AgentWorker> logger)
    {
        _optionsMonitor = optionsMonitor;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Subscribe before taking the snapshot. A reload cancels all loops
                // from this generation, never just the last connected relay.
                using var generation = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                using var subscription = _optionsMonitor.OnChange(_ =>
                {
                    try { generation.Cancel(); } catch (ObjectDisposedException) { }
                });
                var opts = _optionsMonitor.CurrentValue;
                try
                {
                    if (!opts.Enabled)
                    {
                        CancelActiveSessions();
                        await Task.Delay(Timeout.Infinite, generation.Token);
                    }
                    else if (!ValidateOptions(opts, out var primary, out var token, out var error))
                    {
                        _logger.LogError("Invalid VeilAgent configuration: {Error}", error);
                        await Task.Delay(TimeSpan.FromSeconds(10), generation.Token);
                    }
                    else
                    {
                        using var retire = generation.Token.Register(() =>
                        {
                            opts.VeilNet?.Slot.Dispose();
                            foreach (var peer in opts.NetworkPeers) peer.VeilNet?.Slot.Dispose();
                        });
                        var urls = RelayPolicy.Endpoints(primary!, opts.AdditionalRelays);
                        await Task.WhenAll(urls.Select(url => MaintainAsync(opts, url, token, generation.Token)));
                    }
                }
                catch (OperationCanceledException) when (generation.IsCancellationRequested) { }
            }
        }
        finally { CancelActiveSessions(); }
    }

    private async Task MaintainAsync(AgentOptions opts, Uri url, string token, CancellationToken ct)
    {
        var initial = opts.ReconnectInitialDelay > TimeSpan.Zero ? opts.ReconnectInitialDelay : TimeSpan.FromSeconds(2);
        var max = opts.ReconnectMaxDelay >= initial ? opts.ReconnectMaxDelay : initial;
        var delay = TimeSpan.Zero;
        while (!ct.IsCancellationRequested)
        {
            var (connected, rejected) = await RunControlConnectionAsync(opts, url, token, ct);
            delay = connected || (!rejected && delay == TimeSpan.Zero) ? initial : rejected ? max :
                TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, max.TotalSeconds));
            await Task.Delay(delay, ct);
        }
    }

    private async Task<(bool ConnectedOk, bool AuthRejected)> RunControlConnectionAsync(
        AgentOptions opts,
        Uri relayUri,
        string token,
        CancellationToken stoppingToken)
    {
        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var ct = connCts.Token;
        await using var owner = new OutboundLink(opts.Insecure, opts.StreamContentType, opts.CustomHeaders);
        IFrameLink ws;
        var connectedOk = false;
        var authRejected = false;

        try
        {
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                connectCts.CancelAfter(opts.ConnectTimeout);
                _logger.LogInformation("Connecting to relay {Url} as site={Site}…",
                    relayUri.GetLeftPart(UriPartial.Path), opts.SiteId);
                ws = await owner.ConnectAsync(relayUri, connectCts.Token).ConfigureAwait(false);
            }

            VeilCrypto crypto;
            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                hsCts.CancelAfter(opts.ConnectTimeout);
                crypto = await VeilCrypto.ClientHandshakeAsync(
                    (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                    (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                    token: string.Empty,
                    hkdfInfo: VeilCrypto.RelayHkdfInfo,
                    hsCts.Token,
                    paddingMode: TrafficProfile.ParsePadding(opts.Padding)).ConfigureAwait(false);
            }

            using var channel = new SealedChannel(ws, crypto, maxPlaintextBytes: 64 * 1024);

            var hostname = string.IsNullOrWhiteSpace(opts.Hostname) ? Environment.MachineName : opts.Hostname.Trim();
            var proof = RelayProtocol.ComputeAgentProof(token, opts.SiteId, channel.TranscriptHash);
            var reg = new RelayProtocol.AgentRegisterRequest
            {
                Site = opts.SiteId.Trim(),
                Mesh = opts.Mesh != null,
                Proof = proof,
                Targets = opts.EffectiveAllowedTargets.Where(t => !string.IsNullOrWhiteSpace(t)).ToList(),
                Hostname = hostname,
                Version = AgentVersion
            };

            using (var regCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                regCts.CancelAfter(opts.ConnectTimeout);
                await channel.SendSealedAsync(
                    RelayProtocol.EncodeJsonFrame(RelayProtocol.MsgAgentRegister, reg),
                    regCts.Token).ConfigureAwait(false);

                var statusBuf = new byte[4096];
                var n = await channel.ReceiveSealedAsync(statusBuf, regCts.Token).ConfigureAwait(false);
                if (n <= 0 || !RelayProtocol.TryDecodeStatus(statusBuf.AsSpan(0, n), out var status, out var msg))
                {
                    _logger.LogWarning("Relay closed during agent registration");
                    return (false, false);
                }

                if (status != RelayProtocol.StatusOk)
                {
                    _logger.LogError("Relay rejected agent registration: status={Status} {Msg}", status, msg);
                    authRejected = status is RelayProtocol.StatusUnauthorized or RelayProtocol.StatusForbidden;
                    return (false, authRejected);
                }
            }

            connectedOk = true;
            _logger.LogInformation(
                "Agent online site={Site} host={Host} allowedTargets=[{Targets}]",
                opts.SiteId,
                hostname,
                string.Join(", ", reg.Targets));

            var pongSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pongGate = new object();

            var heartbeatTask = RunHeartbeatLoopAsync(
                channel,
                opts,
                () =>
                {
                    lock (pongGate)
                    {
                        pongSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        return pongSignal.Task;
                    }
                },
                connCts);

            var mesh = opts.Mesh is null ? null : new MeshSession(opts.Mesh, _logger);
            var meshTask = mesh?.RunAsync(ct) ?? Task.Delay(Timeout.Infinite, ct);
            var recvTask = RunControlReceiveLoopAsync(
                mesh,
                channel,
                opts,
                relayUri,
                () =>
                {
                    lock (pongGate)
                        pongSignal.TrySetResult();
                },
                connCts);

            await Task.WhenAny(heartbeatTask, recvTask, meshTask).ConfigureAwait(false);
            connCts.Cancel();
            await Task.WhenAll(IgnoreAsync(heartbeatTask), IgnoreAsync(recvTask), IgnoreAsync(meshTask)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // normal service stop
        }
        catch (OperationCanceledException)
        {
            // config reload or heartbeat timeout
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.Net.Sockets.SocketException
            or WebSocketException or HttpRequestException or System.Security.Authentication.AuthenticationException
            or IOException or CryptographicException or InvalidOperationException)
        {
            _logger.LogWarning("Control connection lost: {Msg}", RootMessage(ex));
        }
        finally
        {
            connCts.Cancel();
            await FrameIo.SafeCloseAsync(owner.Link, LinkClose.NormalClosure, "bye", CancellationToken.None)
                .ConfigureAwait(false);
        }

        return (connectedOk, authRejected);
    }

    private async Task RunHeartbeatLoopAsync(
        SealedChannel channel,
        AgentOptions opts,
        Func<Task> preparePongWait,
        CancellationTokenSource connCts)
    {
        var interval = opts.HeartbeatInterval > TimeSpan.Zero ? opts.HeartbeatInterval : TimeSpan.FromSeconds(20);
        var timeout = opts.HeartbeatTimeout > TimeSpan.Zero ? opts.HeartbeatTimeout : TimeSpan.FromSeconds(15);
        var ct = connCts.Token;

        while (!ct.IsCancellationRequested)
        {
            var delay = TrafficProfile.ComputeJitteredDelay(
                interval, opts.HeartbeatJitterPercent, Random.Shared.NextDouble());
            await Task.Delay(delay, ct).ConfigureAwait(false);

            var pongTask = preparePongWait();
            await channel.SendSealedAsync(RelayProtocol.EncodePing(), ct).ConfigureAwait(false);

            try
            {
                await pongTask.WaitAsync(timeout, ct).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                _logger.LogWarning("Relay heartbeat timeout after {Sec:0}s; reconnecting…", timeout.TotalSeconds);
                connCts.Cancel();
                return;
            }
        }
    }

    private async Task RunControlReceiveLoopAsync(
        MeshSession? mesh,
        SealedChannel channel,
        AgentOptions opts,
        Uri relayUri,
        Action onPong,
        CancellationTokenSource connCts)
    {
        var ct = connCts.Token;
        var plainBuf = new byte[64 * 1024];

        while (!ct.IsCancellationRequested)
        {
            var n = await channel.ReceiveSealedAsync(plainBuf, ct).ConfigureAwait(false);
            if (n < 0)
            {
                _logger.LogWarning("Relay closed control connection");
                return;
            }
            if (n == 0)
                continue;

            var msgType = plainBuf[0];
            if (msgType == RelayProtocol.MsgPong)
            {
                onPong();
                continue;
            }

            if (msgType == RelayProtocol.MsgPing)
            {
                await channel.SendSealedAsync(RelayProtocol.EncodePong(), ct).ConfigureAwait(false);
                continue;
            }

            if (msgType == RelayProtocol.MsgMeshCandidates)
            {
                mesh?.Receive(plainBuf.AsSpan(0, n));
                continue;
            }

            if (msgType == RelayProtocol.MsgRelayDial)
            {
                if (!RelayProtocol.TryDecodeJsonFrame<RelayProtocol.RelayDialCommand>(
                        plainBuf.AsSpan(0, n), RelayProtocol.MsgRelayDial, out var dial, out var err) || dial is null)
                {
                    _logger.LogWarning("Malformed dial command from relay: {Err}", err);
                    continue;
                }

                await HandleDialCommandAsync(dial, channel, opts, relayUri, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleDialCommandAsync(
        RelayProtocol.RelayDialCommand dial,
        SealedChannel controlChannel,
        AgentOptions opts,
        Uri relayUri,
        CancellationToken ct)
    {
        var current = opts;
        ct.ThrowIfCancellationRequested();
        if (!current.Enabled)
        {
            await SendDialRejectAsync(controlChannel, dial.Sid, RelayProtocol.StatusForbidden, "agent paused", ct)
                .ConfigureAwait(false);
            return;
        }

        if (!TargetMatcher.IsAllowed(dial.Target, current.EffectiveAllowedTargets, allowWildcardStar: false))
        {
            _logger.LogWarning(
                "[{Sid}] rejected dial from user={User}: target {Target} is not in local AllowedTargets",
                dial.Sid, dial.User, dial.Target);
            await SendDialRejectAsync(
                controlChannel,
                dial.Sid,
                RelayProtocol.StatusForbidden,
                $"target '{dial.Target}' not allowed by agent",
                ct).ConfigureAwait(false);
            return;
        }

        // Relay session IDs are not globally unique. Admission is atomic
        // across control loops, but each network follows its own control link.
        var key = relayUri.AbsoluteUri + "\n" + dial.Sid;
        var sessionCts = TargetMatcher.IsNetwork(dial.Target)
            ? CancellationTokenSource.CreateLinkedTokenSource(ct) : new CancellationTokenSource();
        bool admitted;
        lock (_sessionGate)
            admitted = (current.MaxSessions <= 0 || _activeSessions.Count < current.MaxSessions) &&
                       _activeSessions.TryAdd(key, sessionCts);
        if (!admitted)
        {
            sessionCts.Dispose();
            await SendDialRejectAsync(controlChannel, dial.Sid, RelayProtocol.StatusBusy, "session unavailable", ct);
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var session = new AgentDataSession(dial, current, relayUri, _logger);
                await session.RunAsync(sessionCts.Token).ConfigureAwait(false);
            }
            finally
            {
                if (_activeSessions.TryRemove(key, out var removed))
                    removed.Dispose();
            }
        }, CancellationToken.None);
    }

    private static async Task SendDialRejectAsync(
        SealedChannel channel,
        string sid,
        byte status,
        string msg,
        CancellationToken ct)
    {
        try
        {
            var frame = RelayProtocol.EncodeJsonFrame(
                RelayProtocol.MsgAgentDialReject,
                new RelayProtocol.AgentDialRejectNotice { Sid = sid, Status = status, Msg = msg });
            await channel.SendSealedAsync(frame, ct).ConfigureAwait(false);
        }
        catch { /* ignore */ }
    }

    private void CancelActiveSessions()
    {
        foreach (var kv in _activeSessions)
        {
            try { kv.Value.Cancel(); } catch { /* ignore */ }
        }
    }

    internal static bool ValidateOptions(
        AgentOptions opts,
        out Uri? relayUri,
        out string token,
        out string error)
    {
        relayUri = null;
        token = string.Empty;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(opts.RelayUrl) ||
            !Uri.TryCreate(opts.RelayUrl.Trim(), UriKind.Absolute, out relayUri) ||
            !RelayPolicy.IsSupported(relayUri))
        {
            error = "VeilAgent:RelayUrl requires ws, wss, h2, h3, https, tcp, tls or quic";
            return false;
        }

        if (string.IsNullOrWhiteSpace(opts.SiteId))
        {
            error = "VeilAgent:SiteId is required";
            return false;
        }

        if (opts.Mesh is not null && (!OperatingSystem.IsLinux() || !opts.Mesh.Valid() ||
            relayUri.Scheme != "wss" || opts.Insecure))
        {
            error = "Mesh requires Linux, verified WSS and valid local peer settings";
            return false;
        }

        try
        {
            TrafficProfile.ParsePadding(opts.Padding);
            opts.CheckNetworks();
            if (opts.AdditionalRelays.Length != 0 && (opts.Mesh != null || opts.Insecure))
                throw new ArgumentException("AdditionalRelays requires verified transport without legacy WG Mesh");
            RelayPolicy.Endpoints(relayUri, opts.AdditionalRelays);
        }
        catch (ArgumentException ex) { error = ex.Message; return false; }

        if (opts.HeartbeatJitterPercent is < 0 or > 50)
        {
            error = "VeilAgent:HeartbeatJitterPercent must be 0..50";
            return false;
        }

        token = opts.ResolveToken();
        if (string.IsNullOrWhiteSpace(token))
        {
            error = "VeilAgent:Token (or TokenFile) is required";
            return false;
        }

        return true;
    }

    private static string RootMessage(Exception ex)
    {
        while (ex.InnerException is not null)
            ex = ex.InnerException;
        return ex.Message;
    }

    private static async Task IgnoreAsync(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch { /* expected */ }
    }
}

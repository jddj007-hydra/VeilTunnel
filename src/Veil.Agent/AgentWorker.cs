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
    private readonly object _reloadGate = new();
    private CancellationTokenSource? _connCts;
    private IDisposable? _reloadSub;

    private static readonly string AgentVersion =
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.3.0";

    public AgentWorker(IOptionsMonitor<AgentOptions> optionsMonitor, ILogger<AgentWorker> logger)
    {
        _optionsMonitor = optionsMonitor;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _reloadSub = _optionsMonitor.OnChange(OnOptionsChanged);
        var delay = TimeSpan.Zero;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var opts = _optionsMonitor.CurrentValue;

                if (!opts.Enabled)
                {
                    CancelActiveSessions();
                    _logger.LogInformation("Veil.Agent is disabled by config; waiting for reload…");
                    await WaitUntilConfigChangeOrStopAsync(stoppingToken).ConfigureAwait(false);
                    delay = TimeSpan.Zero;
                    continue;
                }

                if (!ValidateOptions(opts, out var relayUri, out var token, out var validationError))
                {
                    _logger.LogError("Invalid VeilAgent configuration: {Error}", validationError);
                    await DelayOrReloadAsync(TimeSpan.FromSeconds(10), stoppingToken).ConfigureAwait(false);
                    continue;
                }

                if (delay > TimeSpan.Zero)
                {
                    _logger.LogInformation("Reconnecting to relay in {Sec:0.#}s…", delay.TotalSeconds);
                    await DelayOrReloadAsync(delay, stoppingToken).ConfigureAwait(false);
                    if (stoppingToken.IsCancellationRequested)
                        break;
                    // Re-read options after sleep in case config changed.
                    opts = _optionsMonitor.CurrentValue;
                    if (!opts.Enabled || !ValidateOptions(opts, out relayUri, out token, out _))
                    {
                        delay = TimeSpan.Zero;
                        continue;
                    }
                }

                var (connectedOk, authRejected) = await RunControlConnectionAsync(opts, relayUri!, token, stoppingToken)
                    .ConfigureAwait(false);

                if (stoppingToken.IsCancellationRequested)
                    break;

                var initial = opts.ReconnectInitialDelay > TimeSpan.Zero
                    ? opts.ReconnectInitialDelay
                    : TimeSpan.FromSeconds(2);
                var max = opts.ReconnectMaxDelay >= initial
                    ? opts.ReconnectMaxDelay
                    : TimeSpan.FromSeconds(30);

                if (connectedOk)
                {
                    delay = initial;
                }
                else if (authRejected)
                {
                    delay = max;
                }
                else
                {
                    delay = delay <= TimeSpan.Zero
                        ? initial
                        : TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, max.TotalSeconds));
                }
            }
        }
        finally
        {
            _reloadSub?.Dispose();
            CancelActiveSessions();
        }
    }

    private void OnOptionsChanged(AgentOptions _)
    {
        _logger.LogInformation("VeilAgent configuration reloaded; cycling control connection");
        lock (_reloadGate)
        {
            try { _connCts?.Cancel(); } catch { /* ignore */ }
        }
    }

    private async Task<(bool ConnectedOk, bool AuthRejected)> RunControlConnectionAsync(
        AgentOptions opts,
        Uri relayUri,
        string token,
        CancellationToken stoppingToken)
    {
        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        lock (_reloadGate)
            _connCts = connCts;

        var ct = connCts.Token;
        await using var owner = new OutboundLink(opts.Insecure);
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
                    hsCts.Token).ConfigureAwait(false);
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
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.Net.Sockets.SocketException or WebSocketException or System.Security.Authentication.AuthenticationException or IOException or CryptographicException or InvalidOperationException)
        {
            _logger.LogWarning("Control connection lost: {Msg}", RootMessage(ex));
        }
        finally
        {
            lock (_reloadGate)
            {
                if (ReferenceEquals(_connCts, connCts))
                    _connCts = null;
            }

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
            await Task.Delay(interval, ct).ConfigureAwait(false);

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
        var current = _optionsMonitor.CurrentValue;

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

        if (current.MaxSessions > 0 && _activeSessions.Count >= current.MaxSessions)
        {
            _logger.LogWarning("[{Sid}] rejected dial: agent max sessions ({Max}) reached",
                dial.Sid, current.MaxSessions);
            await SendDialRejectAsync(
                controlChannel,
                dial.Sid,
                RelayProtocol.StatusBusy,
                "agent max sessions reached",
                ct).ConfigureAwait(false);
            return;
        }

        var sessionCts = new CancellationTokenSource();
        if (!_activeSessions.TryAdd(dial.Sid, sessionCts))
        {
            sessionCts.Dispose();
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
                if (_activeSessions.TryRemove(dial.Sid, out var removed))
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

    private async Task WaitUntilConfigChangeOrStopAsync(CancellationToken stoppingToken)
    {
        using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        lock (_reloadGate)
            _connCts = waitCts;
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, waitCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { /* config changed or stopping */ }
        finally
        {
            lock (_reloadGate)
            {
                if (ReferenceEquals(_connCts, waitCts))
                    _connCts = null;
            }
        }
    }

    private async Task DelayOrReloadAsync(TimeSpan delay, CancellationToken stoppingToken)
    {
        using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        lock (_reloadGate)
            _connCts = waitCts;
        try
        {
            await Task.Delay(delay, waitCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { /* config changed or stopping */ }
        finally
        {
            lock (_reloadGate)
            {
                if (ReferenceEquals(_connCts, waitCts))
                    _connCts = null;
            }
        }
    }

    private static bool ValidateOptions(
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
            (relayUri.Scheme is not ("ws" or "wss") && !RelayPolicy.IsNative(relayUri)))
        {
            error = "VeilAgent:RelayUrl requires ws, wss, tcp, tls or quic";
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

        try { opts.CheckNetworks(); }
        catch (ArgumentException ex) { error = ex.Message; return false; }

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

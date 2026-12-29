using System.Buffers;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;

namespace Veil.Server.Relay;

/// <summary>
/// ASP.NET Core middleware hosting the Mode D Reverse Relay WebSocket endpoint.
///
/// One bland WebSocket path serves three authenticated roles without putting any
/// secret in HTTP headers or query strings:
///   - Agent control channel  (0x20 AgentRegister → keepalive + receives 0x22 Dial commands)
///   - Agent data channel     (0x23 AgentAttach   → spliced to waiting Client WS)
///   - Client tunnel request  (0x21 ClientConnect → triggers Dial → spliced to Agent Data WS)
///
/// After pairing, the Relay forwards the E2E handshake and tunnel frames unchanged.
/// Negotiated HTTP/3 transport keepalives stop at the Relay.
/// </summary>
public sealed class VeilRelayMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IOptionsMonitor<VeilRelayOptions> _options;
    private readonly VeilRelayRegistry _registry;
    private readonly ILogger<VeilRelayMiddleware> _logger;
    private readonly bool _enforcePath;
    private readonly bool _hasNext;

    public VeilRelayMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilRelayOptions> options,
        VeilRelayRegistry registry,
        ILogger<VeilRelayMiddleware> logger)
        : this(next, options, registry, logger, enforcePath: true, hasNext: true)
    {
    }

    internal VeilRelayMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilRelayOptions> options,
        VeilRelayRegistry registry,
        ILogger<VeilRelayMiddleware> logger,
        bool enforcePath,
        bool hasNext = false)
    {
        _next = next;
        _options = options;
        _registry = registry;
        _logger = logger;
        _enforcePath = enforcePath;
        _hasNext = hasNext;
    }

    public Task InvokeAsync(HttpContext context) => InvokeCoreAsync(context, pathAlreadyMatched: false);

    internal Task InvokeMatchedAsync(HttpContext context) => InvokeCoreAsync(context, pathAlreadyMatched: true);

    private async Task InvokeCoreAsync(HttpContext context, bool pathAlreadyMatched)
    {
        var opts = _options.CurrentValue;

        if (_enforcePath && !pathAlreadyMatched && !IsPathMatch(context.Request.Path, opts.Path))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (!context.WebSockets.IsWebSocketRequest)
        {
            var streamContentType = string.IsNullOrWhiteSpace(opts.StreamContentType)
                ? TrafficProfile.DefaultContentType
                : opts.StreamContentType.Trim();
            if (HttpStreamServer.IsTunnelStreamRequest(context, streamContentType))
            {
                var streamIp = VeilMiddleware.GetClientIp(context);
                await HttpStreamServer.PrepareStreamResponseAsync(context, streamContentType).ConfigureAwait(false);
                var streamLink = new StreamLink(context.Request.Body, context.Response.Body, flushOnSend: true);
                await ServeAsync(streamLink, streamIp, context.RequestAborted,
                    http3: HttpProtocol.IsHttp3(context.Request.Protocol)).ConfigureAwait(false);
                return;
            }

            if (opts.FallbackToNextMiddleware || !string.IsNullOrWhiteSpace(opts.FallbackUrl))
            {
                if (_hasNext)
                {
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("Bad Request").ConfigureAwait(false);
            return;
        }

        var socket = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
        await ServeAsync(new WebSocketLink(socket), VeilMiddleware.GetClientIp(context), context.RequestAborted);
    }

    internal async Task ServeAsync(IFrameLink ws, string remoteIp, CancellationToken ct, bool http3 = false)
    {
        var opts = _options.CurrentValue;
        var connId = ShortId();
        var wsOwnedByHandler = false;
        try
        {
            // Phase 1: Ephemeral ECDH relay transport handshake (no secret on HTTP).
            VeilCrypto crypto;
            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                hsCts.CancelAfter(opts.HandshakeTimeout);
                try
                {
                    crypto = await VeilCrypto.ServerHandshakeAsync(
                        (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                        (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                        token: string.Empty,
                        hkdfInfo: VeilCrypto.RelayHkdfInfo,
                        hsCts.Token,
                        preferredPadding: TrafficProfile.ParsePadding(opts.Padding)).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or InvalidOperationException or CryptographicException)
                {
                    _logger.LogDebug(ex, "[{Conn}] relay transport handshake failed from {Ip}", connId, remoteIp);
                    await FrameIo.SafeCloseAsync(ws, LinkClose.ProtocolError, "hs", CancellationToken.None)
                        .ConfigureAwait(false);
                    return;
                }
            }

            var channel = new SealedChannel(ws, crypto, maxPlaintextBytes: 64 * 1024);
            byte[] firstPlain = new byte[64 * 1024];
            int firstLen;

            using (var authCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                authCts.CancelAfter(opts.HandshakeTimeout);
                try
                {
                    firstLen = await channel.ReceiveSealedAsync(firstPlain, authCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or InvalidOperationException or CryptographicException)
                {
                    channel.Dispose();
                    _logger.LogDebug(ex, "[{Conn}] initial relay frame failed from {Ip}", connId, remoteIp);
                    await FrameIo.SafeCloseAsync(ws, LinkClose.PolicyViolation, "auth", CancellationToken.None)
                        .ConfigureAwait(false);
                    return;
                }
            }

            if (firstLen <= 0)
            {
                channel.Dispose();
                return;
            }

            var msgType = firstPlain[0];
            var frameCopy = firstPlain.AsSpan(0, firstLen).ToArray();

            switch (msgType)
            {
                case RelayProtocol.MsgAgentRegister:
                    wsOwnedByHandler = true;
                    await HandleAgentControlAsync(ws, channel, frameCopy, connId, remoteIp, ct)
                        .ConfigureAwait(false);
                    break;

                case RelayProtocol.MsgClientDatagram:
                case RelayProtocol.MsgClientConnect:
                    wsOwnedByHandler = true;
                    await HandleClientConnectAsync(ws, channel, frameCopy, connId, remoteIp, ct, http3)
                        .ConfigureAwait(false);
                    break;

                case RelayProtocol.MsgAgentAttach:
                    wsOwnedByHandler = true;
                    await HandleAgentAttachAsync(ws, channel, frameCopy, connId, remoteIp, ct, http3)
                        .ConfigureAwait(false);
                    break;

                default:
                    await SendStatusSafeAsync(channel, RelayProtocol.StatusBadRequest, "unsupported operation", ct)
                        .ConfigureAwait(false);
                    channel.Dispose();
                    await FrameIo.SafeCloseAsync(ws, LinkClose.InvalidPayloadData, "bad op", CancellationToken.None)
                        .ConfigureAwait(false);
                    break;
            }
        }
        finally
        {
            if (!wsOwnedByHandler)
            {
                await FrameIo.SafeCloseAsync(ws, LinkClose.NormalClosure, "bye", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            await ws.DisposeAsync();
        }
    }

    private async Task HandleAgentControlAsync(
        IFrameLink ws,
        SealedChannel channel,
        byte[] registerFrame,
        string connId,
        string remoteIp,
        CancellationToken requestAborted)
    {
        var opts = _options.CurrentValue;
        using var ownedChannel = channel;

        if (!RelayProtocol.TryDecodeJsonFrame<RelayProtocol.AgentRegisterRequest>(
                registerFrame, RelayProtocol.MsgAgentRegister, out var req, out var decodeErr) || req is null)
        {
            await SendStatusSafeAsync(channel, RelayProtocol.StatusBadRequest, decodeErr ?? "bad register", requestAborted)
                .ConfigureAwait(false);
            await FrameIo.SafeCloseAsync(ws, LinkClose.InvalidPayloadData, "bad register", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        var auth = VeilRelayAuth.AuthenticateAgent(opts, req.Site, channel.TranscriptHash, req.Proof);
        if (!auth.Ok)
        {
            _logger.LogWarning("[{Conn}] agent auth rejected site={Site} ip={Ip}: {Reason}",
                connId, req.Site, remoteIp, auth.FailReason);
            await SendStatusSafeAsync(channel, auth.FailStatus, auth.FailReason, requestAborted)
                .ConfigureAwait(false);
            await FrameIo.SafeCloseAsync(ws, LinkClose.PolicyViolation, "auth", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        var site = auth.Site!;
        var siteId = site.Id.Trim();
        using var agentCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted);
        var handle = new AgentControlHandle
        {
            ConnectionId = connId,
            SiteId = siteId,
            TokenFingerprint = VeilRelayAuth.TokenFingerprint(site.Token),
            RemoteIp = remoteIp,
            Hostname = req.Hostname,
            Version = req.Version,
            AdvertisedTargets = req.Targets?.Where(t => !string.IsNullOrWhiteSpace(t)).ToList() ?? [],
            Channel = channel,
            Cts = agentCts
        };

        _registry.RegisterAgent(handle);
        try
        {
            await channel.SendSealedAsync(
                RelayProtocol.EncodeStatus(RelayProtocol.StatusOk, "registered"),
                agentCts.Token).ConfigureAwait(false);

            handle.MeshReady = req.Mesh;
            _logger.LogInformation(
                "[{Conn}] agent online site={Site} host={Host} ip={Ip} targets=[{Targets}]",
                connId,
                siteId,
                handle.Hostname ?? "-",
                remoteIp,
                string.Join(", ", handle.AdvertisedTargets));

            var plainBuf = new byte[64 * 1024];
            while (!agentCts.IsCancellationRequested && ws.IsOpen)
            {
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(agentCts.Token);
                var idle = _options.CurrentValue.AgentIdleTimeout;
                if (idle > TimeSpan.Zero)
                    readCts.CancelAfter(idle);

                int n;
                try
                {
                    n = await channel.ReceiveSealedAsync(plainBuf, readCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!agentCts.IsCancellationRequested)
                {
                    _logger.LogWarning("[{Conn}] agent idle timeout site={Site}", connId, siteId);
                    break;
                }
                catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException or CryptographicException)
                {
                    _logger.LogDebug(ex, "[{Conn}] agent control closed site={Site}", connId, siteId);
                    break;
                }

                if (n < 0)
                    break;
                if (n == 0)
                    continue;

                handle.LastSeenAt = DateTimeOffset.UtcNow;

                var type = plainBuf[0];
                if (type == RelayProtocol.MsgPing)
                {
                    await channel.SendSealedAsync(RelayProtocol.EncodePong(), agentCts.Token).ConfigureAwait(false);
                }
                else if (type == RelayProtocol.MsgAgentDialReject)
                {
                    if (RelayProtocol.TryDecodeJsonFrame<RelayProtocol.AgentDialRejectNotice>(
                            plainBuf.AsSpan(0, n), RelayProtocol.MsgAgentDialReject, out var rej, out _) && rej is not null)
                    {
                        _logger.LogWarning("[{Conn}] agent rejected dial sid={Sid} site={Site}: {Msg}",
                            connId, rej.Sid, siteId, rej.Msg);
                        _registry.TryRejectPending(rej.Sid, siteId, rej.Status, rej.Msg);
                    }
                }
            }
        }
        finally
        {
            _registry.UnregisterAgent(siteId, connId);
            await FrameIo.SafeCloseAsync(ws, LinkClose.NormalClosure, "bye", CancellationToken.None)
                .ConfigureAwait(false);
            _logger.LogInformation("[{Conn}] agent offline site={Site} ip={Ip}", connId, siteId, remoteIp);
        }
    }

    private async Task HandleAgentAttachAsync(
        IFrameLink ws,
        SealedChannel channel,
        byte[] attachFrame,
        string connId,
        string remoteIp,
        CancellationToken requestAborted,
        bool http3)
    {
        if (!RelayProtocol.TryDecodeJsonFrame<RelayProtocol.AgentAttachRequest>(
                attachFrame, RelayProtocol.MsgAgentAttach, out var req, out var decodeErr) || req is null)
        {
            await SendStatusSafeAsync(channel, RelayProtocol.StatusBadRequest, decodeErr ?? "bad attach", requestAborted)
                .ConfigureAwait(false);
            channel.Dispose();
            await FrameIo.SafeCloseAsync(ws, LinkClose.InvalidPayloadData, "bad attach", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        var (ok, failStatus, failReason, waitCompletion) = _registry.TryAttachAgent(
            req.Sid,
            channel.TranscriptHash,
            req.Proof,
            ws,
            channel,
            http3 && req.NetworkKeepAlive);

        if (!ok || waitCompletion is null)
        {
            _logger.LogWarning("[{Conn}] agent attach rejected sid={Sid} ip={Ip}: {Reason}",
                connId, req.Sid, remoteIp, failReason);
            await SendStatusSafeAsync(channel, failStatus, failReason, requestAborted).ConfigureAwait(false);
            channel.Dispose();
            await FrameIo.SafeCloseAsync(ws, LinkClose.PolicyViolation, "attach", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        // Keep this HTTP request alive until HandleClientConnectAsync finishes splicing and closes both sockets.
        await waitCompletion.ConfigureAwait(false);
    }

    private async Task HandleClientConnectAsync(
        IFrameLink clientWs,
        SealedChannel clientChannel,
        byte[] connectFrame,
        string sid,
        string clientIp,
        CancellationToken requestAborted,
        bool http3)
    {
        var opts = _options.CurrentValue;

        if (!RelayProtocol.TryDecodeJsonFrame<RelayProtocol.ClientConnectRequest>(
                connectFrame, connectFrame[0], out var req, out var decodeErr) || req is null ||
            TargetMatcher.IsUdp(req.Target) != (connectFrame[0] == RelayProtocol.MsgClientDatagram))
        {
            await SendStatusSafeAsync(clientChannel, RelayProtocol.StatusBadRequest, decodeErr ?? "bad connect", requestAborted)
                .ConfigureAwait(false);
            clientChannel.Dispose();
            await FrameIo.SafeCloseAsync(clientWs, LinkClose.InvalidPayloadData, "bad connect", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        var auth = VeilRelayAuth.AuthenticateAndAuthorizeClient(
            opts,
            req.User,
            req.Site,
            req.Target,
            clientChannel.TranscriptHash,
            req.Proof,
            DateTimeOffset.UtcNow);

        if (!auth.Ok)
        {
            _logger.LogWarning(
                "[{Sid}] client denied user={User} site={Site} target={Target} ip={Ip}: {Reason}",
                sid,
                string.IsNullOrWhiteSpace(req.User) ? "-" : req.User,
                req.Site,
                req.Target,
                clientIp,
                auth.FailReason);
            await SendStatusSafeAsync(clientChannel, auth.FailStatus, auth.FailReason, requestAborted)
                .ConfigureAwait(false);
            clientChannel.Dispose();
            await FrameIo.SafeCloseAsync(clientWs, LinkClose.PolicyViolation, "auth", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        var user = auth.User!;
        var site = auth.Site!;
        var target = auth.NormalizedTarget;
        var agent = _registry.GetOnlineAgent(site.Id);
        if (agent is null)
        {
            _logger.LogInformation(
                "[{Sid}] site offline user={User} site={Site} target={Target} ip={Ip}",
                sid, user.Name, site.Id, target, clientIp);
            await SendStatusSafeAsync(
                clientChannel,
                RelayProtocol.StatusOffline,
                $"site '{site.Id}' is offline",
                requestAborted).ConfigureAwait(false);
            clientChannel.Dispose();
            await FrameIo.SafeCloseAsync(clientWs, LinkClose.NormalClosure, "offline", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        if (!_registry.TryEnterSession(sid, site, user, target, clientIp, opts, out var session, out var busyReason) ||
            session is null)
        {
            _logger.LogWarning("[{Sid}] session busy user={User} site={Site}: {Reason}",
                sid, user.Name, site.Id, busyReason);
            await SendStatusSafeAsync(
                clientChannel,
                RelayProtocol.StatusBusy,
                busyReason ?? "max sessions reached",
                requestAborted).ConfigureAwait(false);
            clientChannel.Dispose();
            await FrameIo.SafeCloseAsync(clientWs, LinkClose.PolicyViolation, "busy", CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        PendingSession? pending = null;
        AttachOutcome outcome = default;
        var hasAttachedAgent = false;

        try
        {
            pending = _registry.CreatePending(sid, site.Id, user.Name, target);
            var dialCmd = new RelayProtocol.RelayDialCommand
            {
                Sid = sid,
                Key = Convert.ToBase64String(pending.AttachKey),
                Target = target,
                User = user.Name
            };

            try
            {
                using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted, session.Cts.Token);
                sendCts.CancelAfter(opts.DialTimeout);
                await agent.SendDialAsync(dialCmd, sendCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException or ObjectDisposedException)
            {
                _logger.LogWarning(ex, "[{Sid}] failed to send dial to site={Site}", sid, site.Id);
                await SendStatusSafeAsync(
                    clientChannel,
                    RelayProtocol.StatusOffline,
                    $"site '{site.Id}' agent disconnected",
                    CancellationToken.None).ConfigureAwait(false);
                clientChannel.Dispose();
                await FrameIo.SafeCloseAsync(clientWs, LinkClose.NormalClosure, "offline", CancellationToken.None)
                    .ConfigureAwait(false);
                return;
            }

            try
            {
                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted, session.Cts.Token);
                waitCts.CancelAfter(opts.DialTimeout);
                outcome = await pending.Tcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!requestAborted.IsCancellationRequested && !session.Cts.IsCancellationRequested)
            {
                _logger.LogWarning("[{Sid}] agent dial timeout site={Site} target={Target}", sid, site.Id, target);
                await SendStatusSafeAsync(
                    clientChannel,
                    RelayProtocol.StatusTimeout,
                    "agent dial timeout",
                    CancellationToken.None).ConfigureAwait(false);
                clientChannel.Dispose();
                await FrameIo.SafeCloseAsync(clientWs, LinkClose.InternalServerError, "timeout", CancellationToken.None)
                    .ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                clientChannel.Dispose();
                return;
            }

            if (!outcome.Ok)
            {
                _logger.LogWarning("[{Sid}] agent rejected dial user={User} site={Site} target={Target}: {Msg}",
                    sid, user.Name, site.Id, target, outcome.FailMessage);
                await SendStatusSafeAsync(clientChannel, outcome.FailStatus, outcome.FailMessage, CancellationToken.None)
                    .ConfigureAwait(false);
                clientChannel.Dispose();
                await FrameIo.SafeCloseAsync(clientWs, LinkClose.PolicyViolation, "rejected", CancellationToken.None)
                    .ConfigureAwait(false);
                return;
            }

            hasAttachedAgent = true;
            bool clientKeepAlive = http3 && req.NetworkKeepAlive && TargetMatcher.IsNetwork(target);
            bool agentKeepAlive = clientKeepAlive && outcome.NetworkKeepAlive;

            // Notify Agent FIRST, then Client, before starting raw WS↔WS splice so the
            // Client's E2E ClientHello can never overtake StatusOk on Agent's TCP stream.
            using (var pairCts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted, session.Cts.Token))
            {
                pairCts.CancelAfter(opts.HandshakeTimeout);
                await outcome.AgentChannel!.SendSealedAsync(RelayProtocol.EncodePaired(agentKeepAlive), pairCts.Token)
                    .ConfigureAwait(false);
                await clientChannel.SendSealedAsync(RelayProtocol.EncodePaired(clientKeepAlive), pairCts.Token)
                    .ConfigureAwait(false);
            }

            outcome.AgentChannel!.Dispose();
            clientChannel.Dispose();

            _logger.LogInformation(
                "[{Sid}] relay paired user={User} ip={Ip} site={Site} target={Target}",
                sid, user.Name, clientIp, site.Id, target);

            await SpliceAsync(clientWs, outcome.AgentWs!, session, opts, requestAborted, clientKeepAlive, agentKeepAlive)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException)
        {
            _logger.LogDebug(ex, "[{Sid}] relay session ended", sid);
            clientChannel.Dispose();
            outcome.AgentChannel?.Dispose();
        }
        finally
        {
            if (pending is not null)
                _registry.RemovePending(sid);

            if (hasAttachedAgent)
            {
                await FrameIo.SafeCloseAsync(outcome.AgentWs, LinkClose.NormalClosure, "done", CancellationToken.None)
                    .ConfigureAwait(false);
                outcome.Completed!.TrySetResult();

                var dur = (DateTimeOffset.UtcNow - session.StartedAt).TotalSeconds;
                _logger.LogInformation(
                    "[{Sid}] relay closed user={User} ip={Ip} site={Site} target={Target} up={Up}B down={Down}B dur={Dur:0.1}s",
                    sid,
                    user.Name,
                    clientIp,
                    site.Id,
                    target,
                    Interlocked.Read(ref session.BytesClientToAgent),
                    Interlocked.Read(ref session.BytesAgentToClient),
                    dur);
            }

            await FrameIo.SafeCloseAsync(clientWs, LinkClose.NormalClosure, "done", CancellationToken.None)
                .ConfigureAwait(false);
            _registry.ExitSession(sid);
        }
    }

    private async Task SpliceAsync(
        IFrameLink clientWs,
        IFrameLink agentWs,
        ActiveSession session,
        VeilRelayOptions opts,
        CancellationToken requestAborted,
        bool clientKeepAlive,
        bool agentKeepAlive)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(requestAborted, session.Cts.Token);
        if (opts.IdleTimeout > TimeSpan.Zero)
            linked.CancelAfter(opts.IdleTimeout);

        var bufSize = Math.Clamp(opts.BufferSize, 4096, 256 * 1024);

        var c2a = PumpFramesAsync(clientWs, agentWs, bufSize, linked, opts.IdleTimeout,
            n => Interlocked.Add(ref session.BytesClientToAgent, n), clientKeepAlive);
        var a2c = PumpFramesAsync(agentWs, clientWs, bufSize, linked, opts.IdleTimeout,
            n => Interlocked.Add(ref session.BytesAgentToClient, n), agentKeepAlive);

        var finished = await Task.WhenAny(c2a, a2c).ConfigureAwait(false);
        if (!linked.IsCancellationRequested)
            await FrameIo.SafeCloseAsync(finished == a2c ? clientWs : agentWs,
                LinkClose.NormalClosure, "eof", linked.Token);
        linked.Cancel();
        await Task.WhenAll(IgnoreAsync(c2a), IgnoreAsync(a2c)).ConfigureAwait(false);
    }

    internal static async Task PumpFramesAsync(
        IFrameLink src,
        IFrameLink dst,
        int bufSize,
        CancellationTokenSource sessionCts,
        TimeSpan idleTimeout,
        Action<int> onBytes,
        bool keepAlive = false)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(bufSize);
        var ct = sessionCts.Token;
        bool atBoundary = true;
        try
        {
            while (!ct.IsCancellationRequested &&
                   src.IsOpen &&
                   dst.IsOpen)
            {
                var result = await src.ReceiveAsync(new ArraySegment<byte>(buffer, 0, bufSize), ct)
                    .ConfigureAwait(false);

                if (result.Closed)
                    break;

                // Only standalone empty messages are transport probes. An empty
                // final fragment must still finish the preceding payload.
                if (keepAlive && atBoundary && result.Count == 0 && result.EndOfMessage)
                    continue;
                atBoundary = result.EndOfMessage;

                if (idleTimeout > TimeSpan.Zero)
                {
                    try { sessionCts.CancelAfter(idleTimeout); }
                    catch (ObjectDisposedException) { break; }
                }

                if (result.Count > 0)
                    onBytes(result.Count);

                await dst.SendAsync(
                    new ArraySegment<byte>(buffer, 0, result.Count),
                    result.EndOfMessage,
                    ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* normal teardown */ }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException)
        {
            // peer dropped
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task SendStatusSafeAsync(SealedChannel channel, byte status, string msg, CancellationToken ct)
    {
        try
        {
            using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sendCts.CancelAfter(TimeSpan.FromSeconds(5));
            await channel.SendSealedAsync(RelayProtocol.EncodeStatus(status, msg), sendCts.Token)
                .ConfigureAwait(false);
        }
        catch { /* ignore */ }
    }

    private static async Task IgnoreAsync(Task task)
    {
        try { await task.ConfigureAwait(false); }
        catch { /* expected on cancel */ }
    }

    private static bool IsPathMatch(PathString requestPath, string configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
            return false;

        var a = requestPath.Value?.TrimEnd('/') ?? string.Empty;
        var b = configured.TrimEnd('/');
        if (b.Length == 0)
            b = "/";
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static string ShortId()
    {
        Span<byte> bytes = stackalloc byte[8];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

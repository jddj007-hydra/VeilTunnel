using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Veil.Core;

namespace Veil.Agent;

/// <summary>
/// Handles a single Relay-dispatched data session:
///   1) Outbound WS to Relay → Relay transport handshake → 0x23 AgentAttach → StatusOk("paired")
///   2) E2E ServerHandshake with Client (directly through spliced Relay WS)
///   3) Sealed 0x01 Open → verify target == dial.Target AND locally allowed → TCP connect → StatusOk
///   4) Bidirectional E2E AES-GCM TCP ↔ WebSocket relay
/// </summary>
internal sealed class AgentDataSession
{
    private readonly RelayProtocol.RelayDialCommand _dial;
    private readonly AgentOptions _options;
    private readonly Uri _relayUri;
    private readonly ILogger _logger;

    public AgentDataSession(
        RelayProtocol.RelayDialCommand dial,
        AgentOptions options,
        Uri relayUri,
        ILogger logger)
    {
        _dial = dial;
        _options = options;
        _relayUri = relayUri;
        _logger = logger;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        var sid = _dial.Sid;
        var peerConfig = _options.NetworkPeers.FirstOrDefault(p => p.Target == _dial.Target);
        if (_options.NetworkPeers.Length != 0 && TargetMatcher.IsNetwork(_dial.Target) && peerConfig == null)
            return; // Never substitute the general agent key for a missing peer.
        var secret = peerConfig?.E2eToken ?? _options.E2eToken;
        var networkOptions = peerConfig?.VeilNet ?? _options.VeilNet;
        byte[] attachKey;
        try
        {
            attachKey = Convert.FromBase64String(_dial.Key);
        }
        catch (FormatException)
        {
            _logger.LogWarning("[{Sid}] invalid attach key from relay", sid);
            return;
        }

        await using var owner = new OutboundLink(_options.Insecure, _options.StreamContentType, _options.CustomHeaders);
        IFrameLink ws;
        try
        {
            // 1) Connect outbound data WS to Relay
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                connectCts.CancelAfter(_options.ConnectTimeout);
                ws = await owner.ConnectAsync(_relayUri, connectCts.Token).ConfigureAwait(false);
            }

            // A retry can put data on a different QUIC connection from the
            // control channel. Control heartbeats cannot keep that path alive.
            bool keepAlive = owner.NegotiatedTransport == "h3" && TargetMatcher.IsNetwork(_dial.Target);

            // 2) Relay transport handshake + AgentAttach
            using (var attachCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                attachCts.CancelAfter(_options.ConnectTimeout);
                var relayCrypto = await VeilCrypto.ClientHandshakeAsync(
                    (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                    (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                    token: string.Empty,
                    hkdfInfo: VeilCrypto.RelayHkdfInfo,
                    attachCts.Token,
                    paddingMode: TrafficProfile.ParsePadding(_options.Padding)).ConfigureAwait(false);

                using var relayChannel = new SealedChannel(ws, relayCrypto, maxPlaintextBytes: 16 * 1024);
                var proof = RelayProtocol.ComputeAttachProof(attachKey, sid, relayChannel.TranscriptHash);
                var attachFrame = RelayProtocol.EncodeJsonFrame(
                    RelayProtocol.MsgAgentAttach,
                    new RelayProtocol.AgentAttachRequest { Sid = sid, Proof = proof, NetworkKeepAlive = keepAlive });

                await relayChannel.SendSealedAsync(attachFrame, attachCts.Token).ConfigureAwait(false);

                var statusBuf = new byte[4096];
                var statusLen = await relayChannel.ReceiveSealedAsync(statusBuf, attachCts.Token).ConfigureAwait(false);
                if (statusLen <= 0)
                {
                    _logger.LogWarning("[{Sid}] relay closed during attach", sid);
                    return;
                }

                if (!RelayProtocol.TryDecodeStatus(statusBuf.AsSpan(0, statusLen), out var status, out var msg) ||
                    status != RelayProtocol.StatusOk)
                {
                    _logger.LogWarning("[{Sid}] relay attach failed: status={Status} {Msg}", sid, status, msg);
                    return;
                }
                keepAlive = keepAlive && msg == RelayProtocol.PairedWithKeepAlive;
            }

            // 3) Relay splice is live — run E2E handshake directly with Client.
            using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (_options.IdleTimeout > TimeSpan.Zero)
                sessionCts.CancelAfter(_options.IdleTimeout);

            VeilCrypto e2eCrypto;
            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token))
            {
                hsCts.CancelAfter(_options.ConnectTimeout);
                e2eCrypto = await VeilCrypto.ServerHandshakeAsync(
                    (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                    (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                    token: secret ?? string.Empty,
                    hkdfInfo: VeilCrypto.DirectHkdfInfo,
                    hsCts.Token,
                    preferredPadding: TrafficProfile.ParsePadding(_options.Padding)).ConfigureAwait(false);
            }

            using (e2eCrypto)
            {
                // Only the bounded Open envelope uses these buffers for network
                // sessions. PacketPump owns its own MTU-sized data buffers.
                var recvCap = TargetMatcher.IsNetwork(_dial.Target) ? 4096 : Math.Max(_options.BufferSize, 64 * 1024);
                var sealedBuf = new byte[recvCap + VeilCrypto.MaxFrameOverhead + 64];
                var plainBuf = new byte[recvCap];

                // 4) Encrypted Open frame from Client
                int openLen;
                using (var openCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token))
                {
                    openCts.CancelAfter(_options.ConnectTimeout);
                    openLen = await ReceiveSealedAsync(ws, e2eCrypto, sealedBuf, plainBuf, openCts.Token)
                        .ConfigureAwait(false);
                }

                if (openLen <= 0)
                    return;

                if (!RelayProtocol.TryDecodeOpen(plainBuf.AsSpan(0, openLen), out var open, out var decodeErr) || open is null)
                {
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusBadRequest, decodeErr ?? "bad open", ct)
                        .ConfigureAwait(false);
                    return;
                }

                var requested = open.T.Trim();
                bool network = TargetMatcher.IsNetwork(requested);
                string host = string.Empty;
                int port = 0;
                if (network ? !TargetMatcher.ValidNetwork(requested) :
                    !TargetMatcher.TryParseEndpoint(requested, out host, out port))
                {
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusBadRequest, "invalid target", ct)
                        .ConfigureAwait(false);
                    return;
                }

                // Security guard: E2E target must match the Relay-authorized dial target AND local allowlist.
                bool datagram = TargetMatcher.IsUdp(requested);
                VeilNetPlan? plan = network && networkOptions != null ? new VeilNetPlan(networkOptions).Negotiate(open.NetworkPlan) : null;
                bool matches = network
                    ? plan != null && !_options.Insecure && !string.IsNullOrWhiteSpace(secret) &&
                      requested == _dial.Target
                    : datagram
                    ? !string.IsNullOrWhiteSpace(secret) && requested.Equals(_dial.Target, StringComparison.OrdinalIgnoreCase)
                    : !TargetMatcher.IsUdp(_dial.Target) && TargetMatcher.NormalizedEquals(requested, _dial.Target);
                if (!matches || !TargetMatcher.IsAllowed(requested, _options.EffectiveAllowedTargets, allowWildcardStar: false))
                {
                    _logger.LogWarning(
                        "[{Sid}] rejected target {Requested} (dial={Dial}, user={User})",
                        sid, requested, _dial.Target, _dial.User);
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusForbidden, "target not allowed by agent", ct)
                        .ConfigureAwait(false);
                    return;
                }

                // Check the complete authorized path without opening a device,
                // dialing a target or competing with an existing QUIC session.
                if (plainBuf[0] == RelayProtocol.MsgNetworkHealth)
                {
                    if (plan != null)
                        await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusOk, plan.Confirmation, sessionCts.Token);
                    return;
                }

                // Negotiate only inside the authorized E2E session. Exactly one target dial follows.
                await using var path = new QuicPath();
                path.UseDatagrams = plan != null && networkOptions!.Datagrams && open.Datagrams && QuicDatagramLink.Available;
                var address = open.Quic switch
                {
                    3 when _options.QuicIpv6 => DirectIpv6.Local(),
                    1 when open.Candidate != null && _options.QuicListenAddresses.Contains(open.Candidate) => open.Candidate,
                    1 => _options.QuicListenAddress,
                    _ => null
                };
                if (QuicPath.CanAttempt(address, secret, _relayUri, _options.Insecure, path.UseDatagrams))
                    await path.OfferAsync(address!, ws, e2eCrypto, sessionCts.Token);
                else if (open.Quic == 2 && open.UdpEndpoint != null &&
                    IPEndPoint.TryParse(open.UdpEndpoint, out var peer) &&
                    StunBinding.Server(_options.QuicStun) is { } stun &&
                    StunBinding.Allowed(peer, stun, _relayUri.IsLoopback) &&
                    await path.DiscoverAsync(_options.QuicStun, secret, _relayUri,
                        _options.Insecure, sessionCts.Token) != null)
                {
                    await path.OfferAsync(IPAddress.Loopback.ToString(), ws, e2eCrypto, sessionCts.Token, peer);
                    if (path.Data == null) await path.DisposeAsync();
                }

                if (plainBuf[0] == RelayProtocol.MsgProbeDirect)
                {
                    await SendSealedStatusAsync(ws, e2eCrypto, path.Data == null
                        ? RelayProtocol.StatusOffline : RelayProtocol.StatusOk, "probe", sessionCts.Token);
                    return; // A connectivity check must never open the requested service.
                }

                // Strict Open uses a distinct opcode so an older Agent rejects it
                // before dialing a target or forwarding application bytes.
                if (plainBuf[0] == RelayProtocol.MsgRequireDirect && path.Data == null)
                {
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusOffline, "direct unavailable", ct);
                    return;
                }

                if (plan != null)
                {
                    // The local profile selects the credential. Only the same
                    // authenticated user, network and negotiated prefixes may resume.
                    var identity = $"{requested}|{plan.Contract}|{_dial.User}";
                    using var device = await networkOptions!.Slot.AcquireAsync(identity,
                        TimeSpan.FromSeconds(networkOptions.InterfaceHoldSeconds), plan.OpenAsync, sessionCts.Token);
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusOk, plan.Confirmation, sessionCts.Token);
                    sessionCts.CancelAfter(Timeout.InfiniteTimeSpan);
                    _logger.LogInformation("[{Sid}] VeilNet active via {Transport}", sid, PacketPump.Mode(path));
                    await PacketPump.RunAsync(device, plan, ws, path, e2eCrypto, sessionCts.Token,
                        summary => _logger.LogInformation("[{Sid}] {Stats}", sid, summary),
                        keepAlive ? PacketPump.RelayProbeInterval : default);
                    return;
                }

                if (datagram)
                {
                    if (!TargetMatcher.TryUdp(requested, out var endpoint)) return;
                    using var udp = new UdpClient(endpoint.AddressFamily);
                    udp.Connect(endpoint);
                    await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusOk, "udp", sessionCts.Token);
                    // The pump resets the shorter of the configured and UDP idle timers on traffic.
                    sessionCts.CancelAfter(Timeout.InfiniteTimeSpan);
                    await DatagramPump.RunAsync(ws, path, e2eCrypto,
                        async stop => (await udp.ReceiveAsync(stop)).Buffer,
                        (payload, stop) => udp.SendAsync(payload, stop), sessionCts.Token, _options.IdleTimeout);
                    return;
                }

                // 5) Dial local / LAN TCP target
                using var tcp = new TcpClient();
                try
                {
                    using var tcpCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
                    tcpCts.CancelAfter(_options.ConnectTimeout);
                    await tcp.ConnectAsync(host, port, tcpCts.Token).ConfigureAwait(false);
                    tcp.NoDelay = true;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[{Sid}] local TCP connect failed to {Host}:{Port}", sid, host, port);
                    await SendSealedStatusAsync(
                        ws,
                        e2eCrypto,
                        RelayProtocol.StatusConnectFailed,
                        $"agent connect failed ({host}:{port})",
                        ct).ConfigureAwait(false);
                    return;
                }

                await SendSealedStatusAsync(ws, e2eCrypto, RelayProtocol.StatusOk, "ok", sessionCts.Token)
                    .ConfigureAwait(false);

                _logger.LogInformation(
                    "[{Sid}] tunnel open user={User} → {Host}:{Port} (e2e)",
                    sid, _dial.User, host, port);

                // 6) Bidirectional encrypted relay
                await using var netStream = tcp.GetStream();
                var data = path.Data ?? ws;
                var watch = path.Data == null ? Task.CompletedTask : QuicPath.WatchAsync(ws, sessionCts);
                if (path.Data != null) _logger.LogInformation("[{Sid}] QUIC direct active", sid);
                var wsToTcp = RelayFramesToTcpAsync(data, netStream, e2eCrypto, sealedBuf, plainBuf, sessionCts);
                var tcpToWs = RelayTcpToFramesAsync(netStream, data, e2eCrypto, sessionCts);

                await Task.WhenAny(wsToTcp, tcpToWs).ConfigureAwait(false);
                sessionCts.Cancel();
                await Task.WhenAll(IgnoreAsync(wsToTcp), IgnoreAsync(tcpToWs), IgnoreAsync(watch)).ConfigureAwait(false);

                _logger.LogInformation("[{Sid}] tunnel closed user={User} → {Host}:{Port}",
                    sid, _dial.User, host, port);
            }
        }
        catch (OperationCanceledException) { /* shutdown or idle */ }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or ArgumentException or
            DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
        {
            _logger.LogWarning(ex, "[{Sid}] VeilNet setup failed", sid);
        }
        catch (CryptographicException ex)
        {
            _logger.LogWarning(ex, "[{Sid}] E2E crypto error (check e2eToken)", sid);
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or WebSocketException or System.Security.Authentication.AuthenticationException or IOException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "[{Sid}] data session ended", sid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(attachKey);
            await FrameIo.SafeCloseAsync(owner.Link, LinkClose.NormalClosure, "done", CancellationToken.None)
                .ConfigureAwait(false);
        }
    }

    private async Task RelayFramesToTcpAsync(
        IFrameLink ws,
        NetworkStream tcp,
        VeilCrypto crypto,
        byte[] sealedBuf,
        byte[] plainBuf,
        CancellationTokenSource sessionCts)
    {
        var ct = sessionCts.Token;
        try
        {
            while (!ct.IsCancellationRequested && ws.IsOpen)
            {
                var plainLen = await ReceiveSealedAsync(ws, crypto, sealedBuf, plainBuf, ct).ConfigureAwait(false);
                TouchIdle(sessionCts);
                if (plainLen < 0)
                    break;
                if (plainLen == 0)
                    continue;

                await tcp.WriteAsync(plainBuf.AsMemory(0, plainLen), ct).ConfigureAwait(false);
                await tcp.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _logger.LogDebug(ex, "[{Sid}] ws→tcp stopped", _dial.Sid);
        }
    }

    private async Task RelayTcpToFramesAsync(
        NetworkStream tcp,
        IFrameLink ws,
        VeilCrypto crypto,
        CancellationTokenSource sessionCts)
    {
        var ct = sessionCts.Token;
        var bufSize = Math.Clamp(_options.BufferSize, 4096, crypto.IsPaddedV2 ? ushort.MaxValue : 64 * 1024);
        var buffer = new byte[bufSize];
        try
        {
            while (!ct.IsCancellationRequested && ws.IsOpen)
            {
                var read = await tcp.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    // Flush in order before canceling the opposite receive. Canceling
                    // a WebSocket read first may reset the peer with bytes in flight.
                    await FrameIo.SafeCloseAsync(ws, LinkClose.NormalClosure, "eof", ct);
                    break;
                }

                TouchIdle(sessionCts);
                var sealedFrame = crypto.Seal(buffer.AsSpan(0, read));
                await ws.SendAsync(sealedFrame, endOfMessage: true, ct)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _logger.LogDebug(ex, "[{Sid}] tcp→ws stopped", _dial.Sid);
        }
    }

    private void TouchIdle(CancellationTokenSource cts)
    {
        if (_options.IdleTimeout <= TimeSpan.Zero)
            return;
        try { cts.CancelAfter(_options.IdleTimeout); }
        catch (ObjectDisposedException) { }
    }

    private static async Task<int> ReceiveSealedAsync(
        IFrameLink ws,
        VeilCrypto crypto,
        byte[] sealedBuf,
        byte[] plainDst,
        CancellationToken ct)
    {
        var result = await FrameIo.ReceiveFullMessageAsync(ws, sealedBuf, ct).ConfigureAwait(false);
        if (result.Closed)
            return -1;
        if (result.Count == 0)
            return 0;

        return crypto.Open(sealedBuf.AsSpan(0, result.Count), plainDst);
    }

    private static async Task SendSealedStatusAsync(
        IFrameLink ws,
        VeilCrypto crypto,
        byte status,
        string msg,
        CancellationToken ct)
    {
        if (!ws.IsOpen)
            return;
        try
        {
            using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sendCts.CancelAfter(TimeSpan.FromSeconds(5));
            var frame = crypto.Seal(RelayProtocol.EncodeStatus(status, msg));
            await ws.SendAsync(frame, endOfMessage: true, sendCts.Token)
                .ConfigureAwait(false);
        }
        catch { /* ignore */ }
    }

    private static async Task IgnoreAsync(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch { /* expected */ }
    }
}

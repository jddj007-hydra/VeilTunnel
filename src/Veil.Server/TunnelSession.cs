using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Veil.Core;
using Veil.Server.Core;

namespace Veil.Server;

/// <summary>
/// One authenticated tunnel session that bridges an <see cref="IFrameLink"/> to a single TCP endpoint.
/// Wire order: crypto handshake → encrypted open/status → encrypted TCP relay.
/// </summary>
internal sealed class TunnelSession
{
    private readonly IFrameLink _link;
    private readonly VeilOptions _options;
    private readonly ILogger _logger;
    private readonly string _sessionId;

    public TunnelSession(IFrameLink link, VeilOptions options, ILogger logger, string sessionId)
    {
        _link = link;
        _options = options;
        _logger = logger;
        _sessionId = sessionId;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (_options.IdleTimeout > TimeSpan.Zero)
            sessionCts.CancelAfter(_options.IdleTimeout);

        var token = sessionCts.Token;
        VeilCrypto? crypto = null;

        try
        {
            // 1) E2E crypto handshake (cleartext public keys only)
            try
            {
                crypto = await VeilCrypto.ServerHandshakeAsync(
                    (buf, c) => FrameIo.ReceiveBinaryMessageAsync(_link, buf, c),
                    (mem, c) => _link.SendAsync(mem, true, c).AsTask(),
                    _options.Token,
                    VeilCrypto.DirectHkdfInfo,
                    token,
                    preferredPadding: TrafficProfile.ParsePadding(_options.Padding)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or WebSocketException or InvalidOperationException or CryptographicException)
            {
                _logger.LogDebug(ex, "[{Id}] crypto handshake failed", _sessionId);
                await SafeCloseAsync(LinkClose.ProtocolError, "hs", ct).ConfigureAwait(false);
                return;
            }

            // 2) Encrypted open control frame.
            // Wrong token ⇒ different KDF keys ⇒ GCM open fails here (auth without HTTP header).
            var openBuf = new byte[Math.Min(_options.BufferSize, 16 * 1024)];
            int openPlainLen;
            try
            {
                openPlainLen = await RecvSealedAsync(_link, crypto, openBuf, token).ConfigureAwait(false);
            }
            catch (CryptographicException ex)
            {
                _logger.LogWarning(ex, "[{Id}] sealed open failed (bad token or tamper)", _sessionId);
                await SafeCloseAsync(LinkClose.PolicyViolation, "auth", ct).ConfigureAwait(false);
                return;
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or WebSocketException or InvalidOperationException)
            {
                _logger.LogDebug(ex, "[{Id}] open frame not received", _sessionId);
                return;
            }

            if (openPlainLen < 0)
            {
                await SafeCloseAsync(LinkClose.NormalClosure, "closed", ct).ConfigureAwait(false);
                return;
            }

            if (!RelayProtocol.TryDecodeOpen(openBuf.AsSpan(0, openPlainLen), out var open, out var decodeErr) || open is null)
            {
                await SendSealedStatusAsync(crypto, Protocol.StatusBadRequest, decodeErr ?? "bad open", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.InvalidPayloadData, "bad open", ct).ConfigureAwait(false);
                return;
            }

            var targetRaw = open.T.Trim();
            if (TargetMatcher.IsNetwork(targetRaw))
            {
                await RunDirectVeilNetAsync(targetRaw, openBuf[0], open, crypto, sessionCts, token, ct)
                    .ConfigureAwait(false);
                return;
            }

            if (openBuf[0] != RelayProtocol.MsgOpen)
            {
                await SendSealedStatusAsync(crypto, Protocol.StatusBadRequest, "unsupported open frame", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.InvalidPayloadData, "bad open", ct).ConfigureAwait(false);
                return;
            }

            if (!Protocol.TryParseEndpoint(targetRaw, out var host, out var port))
            {
                await SendSealedStatusAsync(crypto, Protocol.StatusBadRequest, "invalid target", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.InvalidPayloadData, "bad target", ct).ConfigureAwait(false);
                return;
            }

            if (!IsAllowed(host, port))
            {
                _logger.LogWarning("[{Id}] rejected target {Target}", _sessionId, targetRaw);
                await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "target not allowed", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
                return;
            }

            // 3) Connect TCP
            using var tcp = new TcpClient();
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                connectCts.CancelAfter(_options.ConnectTimeout);
                await tcp.ConnectAsync(host, port, connectCts.Token).ConfigureAwait(false);
                tcp.NoDelay = true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[{Id}] TCP connect failed to {Host}:{Port}", _sessionId, host, port);
                await SendSealedStatusAsync(crypto, Protocol.StatusConnectFailed, "connect failed", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.InternalServerError, "connect failed", ct)
                    .ConfigureAwait(false);
                return;
            }

            await SendSealedStatusAsync(crypto, Protocol.StatusOk, "ok", ct).ConfigureAwait(false);
            _logger.LogInformation("[{Id}] tunnel open → {Host}:{Port} (e2e)", _sessionId, host, port);

            // 4) Bidirectional encrypted relay
            await using var netStream = tcp.GetStream();
            var linkToTcp = RelayLinkToTcpAsync(_link, netStream, crypto, sessionCts, token);
            var tcpToLink = RelayTcpToLinkAsync(netStream, _link, crypto, sessionCts, token);

            try
            {
                await Task.WhenAny(linkToTcp, tcpToLink).ConfigureAwait(false);
                sessionCts.Cancel();
                await Task.WhenAll(IgnoreCancel(linkToTcp), IgnoreCancel(tcpToLink)).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[{Id}] relay ended", _sessionId);
            }
            finally
            {
                try { tcp.Close(); } catch { /* ignore */ }
                await SafeCloseAsync(LinkClose.NormalClosure, "done", CancellationToken.None)
                    .ConfigureAwait(false);
                _logger.LogInformation("[{Id}] tunnel closed", _sessionId);
            }
        }
        finally
        {
            crypto?.Dispose();
        }
    }

    private async Task RunDirectVeilNetAsync(
        string targetRaw,
        byte frameType,
        RelayProtocol.OpenRequest open,
        VeilCrypto crypto,
        CancellationTokenSource sessionCts,
        CancellationToken token,
        CancellationToken ct)
    {
        if (!TargetMatcher.ValidNetwork(targetRaw) ||
            string.IsNullOrWhiteSpace(_options.Token) ||
            !TargetMatcher.IsAllowed(targetRaw, _options.AllowedTargets, allowWildcardStar: false))
        {
            _logger.LogWarning("[{Id}] rejected VeilNet target {Target}", _sessionId, targetRaw);
            await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "target not allowed", ct)
                .ConfigureAwait(false);
            await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
            return;
        }

        if (_options.NetworkPeers.Count > 0)
        {
            var seenTargets = new HashSet<string>(StringComparer.Ordinal);
            var peerPlans = new List<VeilNetOptions>(_options.NetworkPeers.Count);
            foreach (var p in _options.NetworkPeers)
            {
                if (!TargetMatcher.ValidNetwork(p.Target) || !seenTargets.Add(p.Target) || p.VeilNet is null)
                {
                    _logger.LogWarning("[{Id}] invalid direct NetworkPeers configuration", _sessionId);
                    await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "invalid veilnet configuration", ct)
                        .ConfigureAwait(false);
                    await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
                    return;
                }
                peerPlans.Add(p.VeilNet);
            }
            try
            {
                VeilNetPlan.ValidateGroup(peerPlans);
            }
            catch (ArgumentException ex)
            {
                _logger.LogWarning(ex, "[{Id}] overlapping direct NetworkPeers configuration", _sessionId);
                await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "invalid veilnet configuration", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
                return;
            }
        }

        var peerCfg = _options.NetworkPeers.FirstOrDefault(p =>
            string.Equals(p.Target, targetRaw, StringComparison.Ordinal));
        var netOpts = _options.NetworkPeers.Count > 0 ? peerCfg?.VeilNet : _options.VeilNet;
        if (netOpts is null)
        {
            _logger.LogWarning("[{Id}] missing VeilNet config for {Target}", _sessionId, targetRaw);
            await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "veilnet not configured", ct)
                .ConfigureAwait(false);
            await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
            return;
        }

        var plan = new VeilNetPlan(netOpts).Negotiate(open.NetworkPlan);
        if (plan is null)
        {
            _logger.LogWarning("[{Id}] rejected VeilNet plan for {Target}", _sessionId, targetRaw);
            await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "veilnet plan mismatch", ct)
                .ConfigureAwait(false);
            await SafeCloseAsync(LinkClose.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
            return;
        }

        if (frameType == RelayProtocol.MsgNetworkHealth)
        {
            await SendSealedStatusAsync(crypto, Protocol.StatusOk, plan.Confirmation, token).ConfigureAwait(false);
            return;
        }

        try
        {
            var identity = $"{targetRaw}|{plan.Contract}";
            using var device = await netOpts.Slot.AcquireAsync(
                identity,
                TimeSpan.FromSeconds(netOpts.InterfaceHoldSeconds),
                ct2 => _options.DeviceFactory is not null ? _options.DeviceFactory(plan, ct2) : plan.OpenAsync(ct2),
                token).ConfigureAwait(false);

            await SendSealedStatusAsync(crypto, Protocol.StatusOk, plan.Confirmation, token).ConfigureAwait(false);
            sessionCts.CancelAfter(Timeout.InfiniteTimeSpan);
            _logger.LogInformation("[{Id}] direct VeilNet active target={Target} mtu={Mtu}",
                _sessionId, targetRaw, plan.Mtu);

            await DirectPacketPump.RunAsync(
                device,
                plan,
                _link,
                crypto,
                token,
                stats => _logger.LogInformation("[{Id}] {Stats}", _sessionId, stats)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { /* shutdown */ }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException or InvalidOperationException or System.ComponentModel.Win32Exception or PlatformNotSupportedException)
        {
            _logger.LogWarning(ex, "[{Id}] direct VeilNet ended for {Target}", _sessionId, targetRaw);
        }
        finally
        {
            await SafeCloseAsync(LinkClose.NormalClosure, "done", CancellationToken.None).ConfigureAwait(false);
        }
    }

    private bool IsAllowed(string host, int port)
    {
        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Protocol.FormatEndpoint(host, port),
            $"{host}:{port}"
        };

        if (IsLoopback(host))
        {
            candidates.Add($"127.0.0.1:{port}");
            candidates.Add($"localhost:{port}");
            candidates.Add($"[::1]:{port}");
            candidates.Add($"::1:{port}");
        }

        foreach (var allowed in _options.AllowedTargets)
        {
            if (string.IsNullOrWhiteSpace(allowed))
                continue;

            if (!Protocol.TryParseEndpoint(allowed.Trim(), out var ah, out var ap) || ap != port)
                continue;

            if (candidates.Contains(Protocol.FormatEndpoint(ah, ap)) ||
                candidates.Contains($"{ah}:{ap}") ||
                (IsLoopback(ah) && IsLoopback(host)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsLoopback(string host)
        => host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
           || host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
           || host.Equals("::1", StringComparison.OrdinalIgnoreCase)
           || host.Equals("[::1]", StringComparison.OrdinalIgnoreCase);

    private async Task RelayLinkToTcpAsync(
        IFrameLink link, NetworkStream tcp, VeilCrypto crypto,
        CancellationTokenSource sessionCts, CancellationToken ct)
    {
        // Sealed frames are larger than plaintext by nonce+tag (+ optional v2 padding).
        var sealedBuf = new byte[_options.BufferSize + VeilCrypto.MaxFrameOverhead + 64];
        var plainBuf = new byte[_options.BufferSize];
        try
        {
            while (!ct.IsCancellationRequested && link.IsOpen)
            {
                var plainLen = await RecvSealedAsync(link, crypto, sealedBuf, plainBuf, ct).ConfigureAwait(false);
                TouchIdle(sessionCts);

                if (plainLen < 0)
                    break;
                if (plainLen == 0)
                    continue;

                await tcp.WriteAsync(plainBuf.AsMemory(0, plainLen), ct).ConfigureAwait(false);
                await tcp.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* normal */ }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "[{Id}] link→tcp stopped", _sessionId);
        }
    }

    private async Task RelayTcpToLinkAsync(
        NetworkStream tcp, IFrameLink link, VeilCrypto crypto,
        CancellationTokenSource sessionCts, CancellationToken ct)
    {
        var buffer = new byte[Math.Min(_options.BufferSize, crypto.IsPaddedV2 ? ushort.MaxValue : _options.BufferSize)];
        try
        {
            while (!ct.IsCancellationRequested && link.IsOpen)
            {
                var read = await tcp.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read == 0)
                    break;

                TouchIdle(sessionCts);
                var sealedFrame = crypto.Seal(buffer.AsSpan(0, read));
                await link.SendAsync(sealedFrame, endOfMessage: true, ct)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* normal */ }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "[{Id}] tcp→link stopped", _sessionId);
        }
    }

    private async Task SendSealedStatusAsync(VeilCrypto crypto, byte status, string message, CancellationToken ct)
    {
        if (!_link.IsOpen)
            return;

        try
        {
            var payload = Protocol.EncodeStatus(status, message);
            var sealedFrame = crypto.Seal(payload);
            await _link.SendAsync(sealedFrame, endOfMessage: true, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or WebSocketException or OperationCanceledException or CryptographicException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "[{Id}] failed to send status", _sessionId);
        }
    }

    private void TouchIdle(CancellationTokenSource sessionCts)
    {
        if (_options.IdleTimeout <= TimeSpan.Zero)
            return;
        try { sessionCts.CancelAfter(_options.IdleTimeout); }
        catch (ObjectDisposedException) { /* session ending */ }
    }

    private Task SafeCloseAsync(LinkClose status, string description, CancellationToken ct)
        => FrameIo.SafeCloseAsync(_link, status, description, ct);

    /// <returns>plaintext length, or -1 on link close</returns>
    private static Task<int> RecvSealedAsync(
        IFrameLink link, VeilCrypto crypto, byte[] plainDst, CancellationToken ct)
    {
        var sealedBuf = new byte[plainDst.Length + VeilCrypto.MaxFrameOverhead + 64];
        return RecvSealedAsync(link, crypto, sealedBuf, plainDst, ct);
    }

    private static async Task<int> RecvSealedAsync(
        IFrameLink link, VeilCrypto crypto, byte[] sealedBuf, byte[] plainDst, CancellationToken ct)
    {
        var result = await FrameIo.ReceiveFullMessageAsync(link, sealedBuf, ct).ConfigureAwait(false);
        if (result.Closed)
            return -1;
        if (result.Count == 0)
            return 0;

        return crypto.Open(sealedBuf.AsSpan(0, result.Count), plainDst);
    }

    private static async Task IgnoreCancel(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch (OperationCanceledException) { /* expected on teardown */ }
    }
}

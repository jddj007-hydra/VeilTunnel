using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;

namespace Veil.Server;

/// <summary>
/// One authenticated WebSocket session that bridges to a single TCP endpoint.
/// Wire order: crypto handshake → encrypted open/status → encrypted TCP relay.
/// </summary>
internal sealed class TunnelSession
{
    private readonly WebSocket _ws;
    private readonly VeilOptions _options;
    private readonly ILogger _logger;
    private readonly string _sessionId;

    public TunnelSession(WebSocket ws, VeilOptions options, ILogger logger, string sessionId)
    {
        _ws = ws;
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
        SessionCrypto? crypto = null;

        try
        {
            // 1) E2E crypto handshake (cleartext public keys only)
            try
            {
                crypto = await SessionCrypto.ServerHandshakeAsync(
                    (buf, c) => ReceiveIntoAsync(_ws, buf, c),
                    (mem, c) => _ws.SendAsync(mem, WebSocketMessageType.Binary, true, c).AsTask(),
                    _options.Token,
                    token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or InvalidOperationException or CryptographicException)
            {
                _logger.LogDebug(ex, "[{Id}] crypto handshake failed", _sessionId);
                await SafeCloseAsync(WebSocketCloseStatus.ProtocolError, "hs", ct).ConfigureAwait(false);
                return;
            }

            // 2) Encrypted open control frame.
            // Wrong token ⇒ different KDF keys ⇒ GCM open fails here (auth without HTTP header).
            var openBuf = new byte[Math.Min(_options.BufferSize, 16 * 1024)];
            int openPlainLen;
            try
            {
                openPlainLen = await RecvSealedAsync(_ws, crypto, openBuf, token).ConfigureAwait(false);
            }
            catch (CryptographicException ex)
            {
                _logger.LogWarning(ex, "[{Id}] sealed open failed (bad token or tamper)", _sessionId);
                await SafeCloseAsync(WebSocketCloseStatus.PolicyViolation, "auth", ct).ConfigureAwait(false);
                return;
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or InvalidOperationException)
            {
                _logger.LogDebug(ex, "[{Id}] open frame not received", _sessionId);
                return;
            }

            if (openPlainLen < 0)
            {
                await SafeCloseAsync(WebSocketCloseStatus.NormalClosure, "closed", ct).ConfigureAwait(false);
                return;
            }

            if (!Protocol.TryDecodeOpen(openBuf.AsSpan(0, openPlainLen), out var open, out var decodeErr))
            {
                await SendSealedStatusAsync(crypto, Protocol.StatusBadRequest, decodeErr ?? "bad open", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(WebSocketCloseStatus.InvalidPayloadData, "bad open", ct).ConfigureAwait(false);
                return;
            }

            var targetRaw = open!.T.Trim();
            if (!Protocol.TryParseEndpoint(targetRaw, out var host, out var port))
            {
                await SendSealedStatusAsync(crypto, Protocol.StatusBadRequest, "invalid target", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(WebSocketCloseStatus.InvalidPayloadData, "bad target", ct).ConfigureAwait(false);
                return;
            }

            if (!IsAllowed(host, port))
            {
                _logger.LogWarning("[{Id}] rejected target {Target}", _sessionId, targetRaw);
                await SendSealedStatusAsync(crypto, Protocol.StatusForbidden, "target not allowed", ct)
                    .ConfigureAwait(false);
                await SafeCloseAsync(WebSocketCloseStatus.PolicyViolation, "forbidden", ct).ConfigureAwait(false);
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
                await SafeCloseAsync(WebSocketCloseStatus.InternalServerError, "connect failed", ct)
                    .ConfigureAwait(false);
                return;
            }

            await SendSealedStatusAsync(crypto, Protocol.StatusOk, "ok", ct).ConfigureAwait(false);
            _logger.LogInformation("[{Id}] tunnel open → {Host}:{Port} (e2e)", _sessionId, host, port);

            // 4) Bidirectional encrypted relay
            await using var netStream = tcp.GetStream();
            var wsToTcp = RelayWebSocketToTcpAsync(_ws, netStream, crypto, sessionCts, token);
            var tcpToWs = RelayTcpToWebSocketAsync(netStream, _ws, crypto, sessionCts, token);

            try
            {
                await Task.WhenAny(wsToTcp, tcpToWs).ConfigureAwait(false);
                sessionCts.Cancel();
                await Task.WhenAll(IgnoreCancel(wsToTcp), IgnoreCancel(tcpToWs)).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[{Id}] relay ended", _sessionId);
            }
            finally
            {
                try { tcp.Close(); } catch { /* ignore */ }
                await SafeCloseAsync(WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None)
                    .ConfigureAwait(false);
                _logger.LogInformation("[{Id}] tunnel closed", _sessionId);
            }
        }
        finally
        {
            crypto?.Dispose();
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

    private async Task RelayWebSocketToTcpAsync(
        WebSocket ws, NetworkStream tcp, SessionCrypto crypto,
        CancellationTokenSource sessionCts, CancellationToken ct)
    {
        // Sealed frames are larger than plaintext by nonce+tag.
        var sealedBuf = new byte[_options.BufferSize + 64];
        var plainBuf = new byte[_options.BufferSize];
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var plainLen = await RecvSealedAsync(ws, crypto, sealedBuf, plainBuf, ct).ConfigureAwait(false);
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
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _logger.LogDebug(ex, "[{Id}] ws→tcp stopped", _sessionId);
        }
    }

    private async Task RelayTcpToWebSocketAsync(
        NetworkStream tcp, WebSocket ws, SessionCrypto crypto,
        CancellationTokenSource sessionCts, CancellationToken ct)
    {
        var buffer = new byte[_options.BufferSize];
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var read = await tcp.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read == 0)
                    break;

                TouchIdle(sessionCts);
                var sealedFrame = crypto.Seal(buffer.AsSpan(0, read));
                await ws.SendAsync(sealedFrame, WebSocketMessageType.Binary, endOfMessage: true, ct)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* normal */ }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _logger.LogDebug(ex, "[{Id}] tcp→ws stopped", _sessionId);
        }
    }

    private async Task SendSealedStatusAsync(SessionCrypto crypto, byte status, string message, CancellationToken ct)
    {
        if (_ws.State != WebSocketState.Open)
            return;

        try
        {
            var payload = Protocol.EncodeStatus(status, message);
            var sealedFrame = crypto.Seal(payload);
            await _ws.SendAsync(sealedFrame, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or CryptographicException)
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

    private async Task SafeCloseAsync(WebSocketCloseStatus status, string description, CancellationToken ct)
    {
        if (_ws.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
            return;
        try
        {
            await _ws.CloseAsync(status, description, ct).ConfigureAwait(false);
        }
        catch
        {
            try { _ws.Abort(); } catch { /* ignore */ }
        }
    }

    /// <returns>plaintext length, or -1 on WS close</returns>
    private static async Task<int> RecvSealedAsync(
        WebSocket ws, SessionCrypto crypto, byte[] plainDst, CancellationToken ct)
    {
        var sealedBuf = new byte[plainDst.Length + 64];
        return await RecvSealedAsync(ws, crypto, sealedBuf, plainDst, ct).ConfigureAwait(false);
    }

    private static async Task<int> RecvSealedAsync(
        WebSocket ws, SessionCrypto crypto, byte[] sealedBuf, byte[] plainDst, CancellationToken ct)
    {
        var result = await ReceiveFullMessageAsync(ws, sealedBuf, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            return -1;
        if (result.MessageType != WebSocketMessageType.Binary || result.Count == 0)
            return 0;

        return crypto.Open(sealedBuf.AsSpan(0, result.Count), plainDst);
    }

    private static async Task<int> ReceiveIntoAsync(WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var result = await ReceiveFullMessageAsync(ws, buffer, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            throw new WebSocketException("closed during handshake");
        if (result.MessageType != WebSocketMessageType.Binary)
            throw new InvalidOperationException("non-binary handshake frame");
        return result.Count;
    }

    private static async Task<WebSocketReceiveResult> ReceiveFullMessageAsync(
        WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (true)
        {
            if (offset >= buffer.Length)
                throw new InvalidOperationException("WebSocket message exceeds buffer.");

            var result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer, offset, buffer.Length - offset), ct)
                .ConfigureAwait(false);
            offset += result.Count;

            if (result.MessageType == WebSocketMessageType.Close)
                return new WebSocketReceiveResult(offset, WebSocketMessageType.Close, true, result.CloseStatus, result.CloseStatusDescription);

            if (result.EndOfMessage)
                return new WebSocketReceiveResult(offset, result.MessageType, true);
        }
    }

    private static async Task IgnoreCancel(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch (OperationCanceledException) { /* expected on teardown */ }
    }
}

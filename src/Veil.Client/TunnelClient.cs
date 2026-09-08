using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;

namespace Veil.Client;

/// <summary>
/// Listens on a local TCP port and, for each accepted connection, opens a
/// WebSocket to the server and relays bytes bidirectionally.
/// All application payloads after the crypto handshake are AES-GCM sealed.
/// </summary>
internal sealed class TunnelClient
{
    private readonly ClientOptions _opt;
    private readonly Log _log;
    private TcpListener? _listener;

    public TunnelClient(ClientOptions opt, Log log)
    {
        _opt = opt;
        _log = log;
    }

    /// <summary>
    /// Bind the local listener. Separated from <see cref="RunAsync"/> so a caller running
    /// several tunnels can tell "port in use" apart from "accept loop ended".
    /// </summary>
    public IPEndPoint Listen()
    {
        if (_listener is not null)
            return (IPEndPoint)_listener.LocalEndpoint;

        var (localHost, localPort) = ParseLocal(_opt.Local);
        var listener = new TcpListener(
            string.IsNullOrEmpty(localHost) || localHost is "0.0.0.0" or "*"
                ? IPAddress.Any
                : localHost is "127.0.0.1" or "localhost"
                    ? IPAddress.Loopback
                    : IPAddress.Parse(localHost),
            localPort);

        listener.Start();
        _listener = listener;
        var node = string.IsNullOrEmpty(_opt.Node) ? "" : $" node={_opt.Node}";
        _log.Info($"listening on {DescribeListener(listener)} → {_opt.Remote} via {_opt.Server} (e2e crypto{node})");
        return (IPEndPoint)listener.LocalEndpoint;
    }

    /// <summary>
    /// One full control round-trip without relaying data: WS connect → E2E handshake →
    /// sealed Open → status. Verifies reachability, TLS, token and that the server can
    /// reach <c>remote</c>. The server-side TCP connection is closed right away.
    /// </summary>
    public async Task<ProbeResult> ProbeAsync(CancellationToken ct)
    {
        using var ws = CreateWebSocket();
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(_opt.ConnectTimeout);
            await ws.ConnectAsync(_opt.Server, connectCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return ProbeResult.Fail($"connect timeout after {_opt.ConnectTimeout.TotalSeconds:0}s");
        }
        catch (Exception ex)
        {
            return ProbeResult.Fail($"websocket connect failed: {Root(ex).Message}");
        }

        SessionCrypto? crypto = null;
        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            opCts.CancelAfter(_opt.ConnectTimeout);
            var c = opCts.Token;

            crypto = await SessionCrypto.ClientHandshakeAsync(
                (buf, k) => ReceiveIntoAsync(ws, buf, k),
                (mem, k) => ws.SendAsync(mem, WebSocketMessageType.Binary, true, k).AsTask(),
                _opt.Token,
                c).ConfigureAwait(false);

            var sealedOpen = crypto.Seal(Protocol.EncodeOpen(_opt.Remote));
            await ws.SendAsync(sealedOpen, WebSocketMessageType.Binary, true, c).ConfigureAwait(false);

            var plainBuf = new byte[4096];
            var statusLen = await RecvSealedAsync(ws, crypto, plainBuf, c).ConfigureAwait(false);
            if (statusLen <= 0)
            {
                var why = ws.CloseStatusDescription;
                return why is "auth" || ws.CloseStatus == WebSocketCloseStatus.PolicyViolation
                    ? ProbeResult.Fail("server rejected session (check token)")
                    : ProbeResult.Fail($"server closed during handshake ({why ?? "no reason"})");
            }

            if (!Protocol.TryDecodeStatus(plainBuf.AsSpan(0, statusLen), out var status, out var msg))
                return ProbeResult.Fail("unexpected status frame");
            if (status != Protocol.StatusOk)
                return ProbeResult.Fail($"server rejected tunnel: status={status} {msg}");

            // Best-effort polite close, bounded: a wedged peer must not hold the probe open.
            try
            {
                using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                closeCts.CancelAfter(_opt.ConnectTimeout);
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "probe", closeCts.Token)
                    .ConfigureAwait(false);
            }
            catch { /* ignore — result is already known */ }

            return ProbeResult.Success();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return ProbeResult.Fail("handshake timeout");
        }
        catch (Exception ex)
        {
            return ProbeResult.Fail($"handshake failed: {Root(ex).Message}");
        }
        finally
        {
            crypto?.Dispose();
        }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        Listen();
        var listener = _listener!;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient local;
                try
                {
                    local = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }

                local.NoDelay = true;
                var remoteEp = local.Client.RemoteEndPoint?.ToString() ?? "?";
                _log.Info($"accepted {remoteEp}");

                _ = Task.Run(() => HandleLocalAsync(local, remoteEp, ct), CancellationToken.None);
            }
        }
        finally
        {
            try { listener.Stop(); } catch { /* ignore */ }
        }
    }

    private async Task HandleLocalAsync(TcpClient local, string remoteEp, CancellationToken appCt)
    {
        using var localOwned = local;
        try
        {
            while (true)
            {
                appCt.ThrowIfCancellationRequested();

                using var ws = CreateWebSocket();
                SessionCrypto? crypto = null;

                try
                {
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(appCt);
                    connectCts.CancelAfter(_opt.ConnectTimeout);
                    _log.Debug($"connecting WS {_opt.Server.GetLeftPart(UriPartial.Path)}");
                    await ws.ConnectAsync(_opt.Server, connectCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _log.Warn($"websocket connect failed: {ex.Message}");
                    if (!_opt.Reconnect || appCt.IsCancellationRequested)
                        return;

                    await DelayReconnect(appCt).ConfigureAwait(false);
                    if (!IsTcpAlive(local))
                        return;
                    continue;
                }

                try
                {
                    // 1) E2E handshake
                    crypto = await SessionCrypto.ClientHandshakeAsync(
                        (buf, c) => ReceiveIntoAsync(ws, buf, c),
                        (mem, c) => ws.SendAsync(mem, WebSocketMessageType.Binary, true, c).AsTask(),
                        _opt.Token,
                        appCt).ConfigureAwait(false);

                    // 2) Encrypted open
                    var open = Protocol.EncodeOpen(_opt.Remote);
                    var sealedOpen = crypto.Seal(open);
                    await ws.SendAsync(sealedOpen, WebSocketMessageType.Binary, true, appCt).ConfigureAwait(false);

                    var plainBuf = new byte[4096];
                    var statusLen = await RecvSealedAsync(ws, crypto, plainBuf, appCt).ConfigureAwait(false);
                    if (statusLen <= 0)
                    {
                        _log.Error("server closed during handshake");
                        return;
                    }

                    if (!Protocol.TryDecodeStatus(plainBuf.AsSpan(0, statusLen), out var status, out var msg) ||
                        status != Protocol.StatusOk)
                    {
                        _log.Error($"server rejected tunnel: status={status} {msg}");
                        return;
                    }

                    _log.Info($"tunnel established for {remoteEp} (e2e)");
                }
                catch (Exception ex)
                {
                    crypto?.Dispose();
                    _log.Warn($"handshake failed: {ex.Message}");
                    if (!_opt.Reconnect || appCt.IsCancellationRequested || !IsTcpAlive(local))
                        return;
                    await DelayReconnect(appCt).ConfigureAwait(false);
                    continue;
                }

                try
                {
                    await RelayAsync(local, ws, crypto, appCt).ConfigureAwait(false);
                    _log.Info($"tunnel closed for {remoteEp}");
                }
                finally
                {
                    crypto.Dispose();
                }

                return;
            }
        }
        catch (OperationCanceledException) when (appCt.IsCancellationRequested)
        {
            // shutting down
        }
        catch (Exception ex)
        {
            _log.Debug($"session error: {ex.Message}");
        }
    }

    private async Task RelayAsync(TcpClient local, ClientWebSocket ws, SessionCrypto crypto, CancellationToken ct)
    {
        await using var tcp = local.GetStream();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var a = PumpTcpToWsAsync(tcp, ws, crypto, cts.Token);
        var b = PumpWsToTcpAsync(ws, tcp, crypto, cts.Token);

        await Task.WhenAny(a, b).ConfigureAwait(false);
        cts.Cancel();
        try { await Task.WhenAll(Ignore(a), Ignore(b)).ConfigureAwait(false); }
        catch { /* ignore */ }

        try
        {
            if (ws.State is WebSocketState.Open or WebSocketState.CloseReceived)
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None)
                    .ConfigureAwait(false);
        }
        catch { /* ignore */ }
    }

    private async Task PumpTcpToWsAsync(NetworkStream tcp, ClientWebSocket ws, SessionCrypto crypto, CancellationToken ct)
    {
        var buffer = new byte[_opt.BufferSize];
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var n = await tcp.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (n == 0) break;
                var sealedFrame = crypto.Seal(buffer.AsSpan(0, n));
                await ws.SendAsync(sealedFrame, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _log.Debug($"tcp→ws: {ex.Message}");
        }
    }

    private async Task PumpWsToTcpAsync(ClientWebSocket ws, NetworkStream tcp, SessionCrypto crypto, CancellationToken ct)
    {
        var sealedBuf = new byte[_opt.BufferSize + 64];
        var plainBuf = new byte[_opt.BufferSize];
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var result = await ReceiveFullAsync(ws, sealedBuf, ct).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close)
                    break;
                if (result.MessageType != WebSocketMessageType.Binary || result.Count == 0)
                    continue;

                var ptLen = crypto.Open(sealedBuf.AsSpan(0, result.Count), plainBuf);
                if (ptLen <= 0) continue;

                await tcp.WriteAsync(plainBuf.AsMemory(0, ptLen), ct).ConfigureAwait(false);
                await tcp.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _log.Debug($"ws→tcp: {ex.Message}");
        }
    }

    private ClientWebSocket CreateWebSocket()
    {
        var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);

        // Token is never placed on the HTTP upgrade — only mixed into E2E KDF locally.
        // Upgrade looks like a generic browser WebSocket (UA only).
        ws.Options.SetRequestHeader("User-Agent", "Mozilla/5.0");

        if (_opt.Insecure)
        {
            ws.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        }

        return ws;
    }

    private async Task DelayReconnect(CancellationToken ct)
    {
        _log.Info($"reconnect in {_opt.ReconnectDelay.TotalSeconds:0.#}s…");
        await Task.Delay(_opt.ReconnectDelay, ct).ConfigureAwait(false);
    }

    private static async Task<int> ReceiveIntoAsync(WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var result = await ReceiveFullAsync(ws, buffer, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            throw new WebSocketException("closed during handshake");
        if (result.MessageType != WebSocketMessageType.Binary)
            throw new InvalidOperationException("non-binary handshake frame");
        return result.Count;
    }

    private static async Task<int> RecvSealedAsync(
        WebSocket ws, SessionCrypto crypto, byte[] plainDst, CancellationToken ct)
    {
        var sealedBuf = new byte[plainDst.Length + 64];
        var result = await ReceiveFullAsync(ws, sealedBuf, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            return -1;
        if (result.MessageType != WebSocketMessageType.Binary || result.Count == 0)
            return 0;
        return crypto.Open(sealedBuf.AsSpan(0, result.Count), plainDst);
    }

    private static async Task<WebSocketReceiveResult> ReceiveFullAsync(
        WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (true)
        {
            if (offset >= buffer.Length)
                throw new InvalidOperationException("WebSocket message exceeds buffer.");

            var result = await ws.ReceiveAsync(
                    new ArraySegment<byte>(buffer, offset, buffer.Length - offset), ct)
                .ConfigureAwait(false);
            offset += result.Count;

            if (result.MessageType == WebSocketMessageType.Close)
                return new WebSocketReceiveResult(offset, WebSocketMessageType.Close, true,
                    result.CloseStatus, result.CloseStatusDescription);

            if (result.EndOfMessage)
                return new WebSocketReceiveResult(offset, result.MessageType, true);
        }
    }

    private static bool IsTcpAlive(TcpClient c)
    {
        try { return c.Connected; }
        catch { return false; }
    }

    private static async Task Ignore(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch { /* swallow */ }
    }

    internal static (string host, int port) ParseLocal(string input)
    {
        input = input.Trim();
        if (int.TryParse(input, out var portOnly))
            return ("127.0.0.1", portOnly);

        if (input.StartsWith(':') && int.TryParse(input[1..], out var p2))
            return ("127.0.0.1", p2);

        var idx = input.LastIndexOf(':');
        if (idx <= 0 || !int.TryParse(input[(idx + 1)..], out var p) || p is <= 0 or > 65535)
            throw new ArgumentException($"Invalid --local value: {input}");

        return (input[..idx], p);
    }

    private static string DescribeListener(TcpListener l)
    {
        var ep = (IPEndPoint)l.LocalEndpoint;
        return $"{ep.Address}:{ep.Port}";
    }

    private static Exception Root(Exception ex)
    {
        while (ex.InnerException is not null)
            ex = ex.InnerException;
        return ex;
    }
}

internal readonly record struct ProbeResult(bool Ok, string? Error)
{
    public static ProbeResult Success() => new(true, null);
    public static ProbeResult Fail(string error) => new(false, error);
}

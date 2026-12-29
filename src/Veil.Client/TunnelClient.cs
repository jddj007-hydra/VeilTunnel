using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Veil.Client.Core;

namespace Veil.Client;

/// <summary>
/// Listens on a local TCP port and, for each accepted connection, opens a
/// WebSocket to either a direct Veil.Server (modes A/B/C) or a Veil.Relay
/// paired with a remote Veil.Agent (mode D) and relays bytes bidirectionally.
/// All application payloads after the crypto handshake are AES-GCM sealed.
/// </summary>
internal sealed partial class TunnelClient
{
    private readonly ClientOptions _opt;
    private readonly Log _log;
    private readonly RoutePlanner _routes;
    private TcpListener? _listener;
    private int _activeConnections;

    public TunnelClient(ClientOptions opt, Log log)
    {
        _opt = opt;
        _routes = new RoutePlanner(opt);
        if (TargetMatcher.IsNetwork(opt.Remote))
        {
            var verifiedTransport = RelayPolicy.IsEncrypted(opt.Server) && (!opt.Insecure || opt.Server.IsLoopback);
            if (opt.Insecure && opt.AdditionalRelays.Any(r => !Uri.TryCreate(r, UriKind.Absolute, out var u) || !u.IsLoopback))
                throw new ArgumentException("Insecure VeilNet is restricted to loopback endpoints");
            var hasAuth = opt.IsRelayMode
                ? !string.IsNullOrWhiteSpace(opt.E2eToken)
                : !string.IsNullOrWhiteSpace(opt.Token);
            if (!TargetMatcher.ValidNetwork(opt.Remote) || opt.VeilNet == null || !hasAuth || !verifiedTransport)
                throw new ArgumentException("VeilNet requires net://name, secret key, encrypted verified transport and veilNet config");
            _network = new VeilNetPlan(opt.VeilNet);
        }
        else if (opt.VeilNet != null) throw new ArgumentException("veilNet requires net://name");
        if (opt.AdditionalRelays.Length > 0)
        {
            if (_network == null) throw new ArgumentException("additionalRelays requires VeilNet");
            _pool = new RelayPool(RelayPolicy.Endpoints(opt.Server, opt.AdditionalRelays));
        }
        _log = log;
    }

    internal bool DirectReady => _routes.Warm;

    public int ActiveConnections => Volatile.Read(ref _activeConnections);

    /// <summary>
    /// Bind the local listener. Separated from <see cref="RunAsync"/> so a caller running
    /// several tunnels can tell "port in use" apart from "accept loop ended".
    /// </summary>
    public IPEndPoint Listen()
    {
        if (TargetMatcher.IsUdp(_opt.Remote)) return ListenUdp();
        if (_listener is not null)
            return (IPEndPoint)_listener.LocalEndpoint;

        var listener = new TcpListener(TcpBindEndpoint(_opt.Local));

        listener.Start();
        _listener = listener;
        var node = string.IsNullOrEmpty(_opt.Node) ? "" : $" node={_opt.Node}";
        var targetDesc = _opt.IsRelayMode ? $"[{_opt.Site}] {_opt.Remote}" : _opt.Remote;
        var modeDesc = _opt.IsRelayMode ? "relay+e2e" : "e2e crypto";
        _log.Info($"listening on {DescribeListener(listener)} → {targetDesc} via {_opt.Server} ({modeDesc}{node})");
        return (IPEndPoint)listener.LocalEndpoint;
    }

    /// <summary>
    /// One full control round-trip without relaying data: WS connect → (Relay auth + pair) →
    /// E2E handshake → sealed Open → status. Verifies reachability, TLS, token, agent online
    /// state (in Relay mode), and that the target host can reach <c>remote</c>.
    /// </summary>
    private OutboundLink NewOutboundLink() =>
        new(_opt.Insecure, _opt.StreamContentType, _opt.CustomHeaders);

    public async Task<ProbeResult> ProbeAsync(CancellationToken ct)
    {
        await using var owner = NewOutboundLink();
        IFrameLink ws;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(_opt.ConnectTimeout);
            ws = await owner.ConnectAsync(_opt.Server, connectCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return ProbeResult.Fail($"connect timeout after {_opt.ConnectTimeout.TotalSeconds:0}s");
        }
        catch (Exception ex)
        {
            return ProbeResult.Fail($"transport connect failed: {Root(ex).Message}");
        }

        VeilCrypto? crypto = null;
        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            // Relay mode has two sequential handshakes + agent dial round-trip; give a small extra margin.
            var budget = _opt.IsRelayMode
                ? TimeSpan.FromSeconds(Math.Max(_opt.ConnectTimeout.TotalSeconds * 2, 20))
                : _opt.ConnectTimeout;
            opCts.CancelAfter(budget);

            await using var testPath = new QuicPath();
            var est = await EstablishTunnelAsync(ws, opCts.Token, _routes.Strict ? testPath : null).ConfigureAwait(false);
            if (!est.Ok)
                return ProbeResult.Fail(est.Error!);

            crypto = est.Crypto;

            try
            {
                using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                closeCts.CancelAfter(TimeSpan.FromSeconds(5));
                await ws.CloseAsync(LinkClose.NormalClosure, "probe", closeCts.Token)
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
        if (_network != null) { await RunNetworkAsync(ct); return; }
        Listen();
        if (_udpListener != null) { await RunUdpAsync(ct); return; }
        var listener = _listener!;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var monitor = _routes.Background ? MonitorAsync(lifetime.Token) : Task.CompletedTask;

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
            try { listener.Stop(); } catch { }
            lifetime.Cancel();
            await Ignore(monitor);
        }
    }

    private async Task MonitorAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Clamp(_opt.ProbeIntervalSeconds, 10, 3600)));
        do
        {
            if (!QuicPath.Supported) return;
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(15));
            await using var owner = NewOutboundLink();
            await using var path = new QuicPath();
            var attempted = _routes.Current;
            try
            {
                var link = await owner.ConnectAsync(_opt.Server, budget.Token);
                var result = await EstablishTunnelAsync(link, budget.Token, path, true);
                result.Crypto?.Dispose();
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _routes.Record(attempted, false);
                _log.Debug($"direct probe failed: {Root(ex).Message}");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }

    private async Task HandleLocalAsync(TcpClient local, string remoteEp, CancellationToken appCt)
    {
        Interlocked.Increment(ref _activeConnections);
        using var localOwned = local;
        try
        {
            while (true)
            {
                appCt.ThrowIfCancellationRequested();

                await using var owner = NewOutboundLink();
                IFrameLink ws;
                await using var path = new QuicPath();
                VeilCrypto? crypto = null;

                try
                {
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(appCt);
                    connectCts.CancelAfter(_opt.ConnectTimeout);
                    _log.Debug($"connecting {_opt.Server.GetLeftPart(UriPartial.Path)}");
                    ws = await owner.ConnectAsync(_opt.Server, connectCts.Token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _log.Warn($"transport connect failed: {Root(ex).Message}");
                    if (!_opt.Reconnect || appCt.IsCancellationRequested)
                        return;

                    await DelayReconnect(appCt).ConfigureAwait(false);
                    if (!IsTcpAlive(local))
                        return;
                    continue;
                }

                try
                {
                    using var setup = CancellationTokenSource.CreateLinkedTokenSource(appCt);
                    if (_opt.IsRelayMode)
                        setup.CancelAfter(TimeSpan.FromSeconds(Math.Max(_opt.ConnectTimeout.TotalSeconds * 2, 20)));
                    var est = await EstablishTunnelAsync(ws, setup.Token, path).ConfigureAwait(false);
                    if (!est.Ok)
                    {
                        _log.Error(est.Error!);
                        if (path.Negotiated || est.Permanent || !_opt.Reconnect || appCt.IsCancellationRequested || !IsTcpAlive(local))
                            return;
                        await DelayReconnect(appCt).ConfigureAwait(false);
                        continue;
                    }

                    crypto = est.Crypto!;
                    var kind = path.Data != null
                        ? (path.Punched ? "QUIC punched (e2e)" : "QUIC direct (e2e)")
                        : _opt.IsRelayMode ? $"relay→{_opt.Site} (e2e)" : "e2e";
                    _log.Info($"tunnel established for {remoteEp} ({kind})");
                }
                catch (Exception ex)
                {
                    crypto?.Dispose();
                    _log.Warn($"handshake failed: {Root(ex).Message}");
                    if (path.Negotiated) return; // never replay an ambiguous Open
                    if (!_opt.Reconnect || appCt.IsCancellationRequested || !IsTcpAlive(local))
                        return;
                    await DelayReconnect(appCt).ConfigureAwait(false);
                    continue;
                }

                try
                {
                    using var session = CancellationTokenSource.CreateLinkedTokenSource(appCt);
                    var watch = path.Data == null ? Task.CompletedTask : QuicPath.WatchAsync(ws, session);
                    try { await RelayAsync(local, path.Data ?? ws, crypto, session.Token).ConfigureAwait(false); }
                    finally
                    {
                        session.Cancel();
                        await Ignore(watch).ConfigureAwait(false);
                    }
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
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
        }
    }

    private async Task<EstablishResult> EstablishTunnelAsync(IFrameLink ws, CancellationToken ct, QuicPath? path = null,
        bool probe = false, Uri? endpoint = null, bool health = false, bool requestKeepAlive = false)
    {
        var relay = endpoint ?? _opt.Server;
        bool networkKeepAlive = false;
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        // Phase 1 & 2 (Mode D only): authenticate to Relay and pair with the site's Agent.
        if (_opt.IsRelayMode)
        {
            var relayCrypto = await VeilCrypto.ClientHandshakeAsync(
                (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                token: string.Empty,
                hkdfInfo: VeilCrypto.RelayHkdfInfo,
                ct,
                paddingMode: _opt.Padding).ConfigureAwait(false);

            using (var relayChannel = new SealedChannel(ws, relayCrypto, maxPlaintextBytes: 16 * 1024))
            {
                var user = _opt.User?.Trim() ?? string.Empty;
                var site = _opt.Site!.Trim();
                var target = _opt.Remote.Trim();
                var proof = RelayProtocol.ComputeClientProof(
                    _opt.Token,
                    user,
                    site,
                    target,
                    relayChannel.TranscriptHash);

                var req = new RelayProtocol.ClientConnectRequest
                {
                    NetworkKeepAlive = requestKeepAlive,
                    User = user,
                    Site = site,
                    Target = target,
                    Proof = proof
                };

                await relayChannel.SendSealedAsync(
                    RelayProtocol.EncodeJsonFrame(TargetMatcher.IsUdp(target) ? RelayProtocol.MsgClientDatagram : RelayProtocol.MsgClientConnect, req),
                    ct).ConfigureAwait(false);

                var relayStatusBuf = new byte[4096];
                var n = await relayChannel.ReceiveSealedAsync(relayStatusBuf, ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    var why = ws.CloseStatusDescription;
                    return why is "auth" || ws.CloseStatus == LinkClose.PolicyViolation
                        ? EstablishResult.Fail("relay rejected session (check user/token)", permanent: true)
                        : EstablishResult.Fail($"relay closed during connect ({why ?? "no reason"})", permanent: false);
                }

                if (!RelayProtocol.TryDecodeStatus(relayStatusBuf.AsSpan(0, n), out var rStatus, out var rMsg))
                    return EstablishResult.Fail("unexpected relay status frame", permanent: false);

                if (rStatus != RelayProtocol.StatusOk)
                {
                    var perm = rStatus is RelayProtocol.StatusUnauthorized
                        or RelayProtocol.StatusForbidden
                        or RelayProtocol.StatusBadRequest
                        or RelayProtocol.StatusOffline;
                    var detail = string.IsNullOrWhiteSpace(rMsg) ? $"status={rStatus}" : rMsg;
                    return EstablishResult.Fail(detail, permanent: perm);
                }
                networkKeepAlive = requestKeepAlive && rMsg == RelayProtocol.PairedWithKeepAlive;
            }
        }

        // Phase 3 (Direct & Relay E2E): direct end-to-end handshake with Server or Agent.
        var e2eToken = _opt.IsRelayMode ? _opt.E2eToken : _opt.Token;
        VeilCrypto? crypto = null;
        try
        {
            crypto = await VeilCrypto.ClientHandshakeAsync(
                (buf, c) => FrameIo.ReceiveBinaryMessageAsync(ws, buf, c),
                (mem, c) => ws.SendAsync(mem, true, c).AsTask(),
                token: e2eToken,
                hkdfInfo: VeilCrypto.DirectHkdfInfo,
                ct,
                paddingMode: _opt.Padding).ConfigureAwait(false);

            var strict = !health && _opt.IsRelayMode && (_routes.Strict || probe);
            var tryDirect = path != null && _opt.IsRelayMode &&
                (probe || (_network != null && _opt.Mode == RouteMode.Auto) || _routes.TryDirect(System.Diagnostics.Stopwatch.GetElapsedTime(started)));
            var candidate = tryDirect ? _routes.Current : null;
            bool datagrams = path != null && _network != null && _opt.VeilNet!.Datagrams && QuicDatagramLink.Available;
            if (path != null) path.UseDatagrams = datagrams;
            var requestDirect = candidate == "ipv6"
                ? (datagrams || QuicPath.Supported) && RelayPolicy.CanCoordinate(relay, e2eToken, _opt.Insecure)
                : candidate != null && QuicPath.CanAttempt(candidate, e2eToken, relay, _opt.Insecure, datagrams);
            var mapped = candidate == "stun"
                ? await path!.DiscoverAsync(_opt.QuicStun, e2eToken, relay, _opt.Insecure, ct)
                : null;
            if (probe && candidate == "stun" && _opt.QuicStunCompare != null)
            {
                var observation = await path!.CompareMappingAsync(_opt.QuicStunCompare, ct);
                _log.Debug($"UDP mapping across STUN endpoints: {observation}");
            }
            if (strict && !requestDirect && mapped == null)
            {
                crypto.Dispose();
                _routes.Record(candidate, false);
                return EstablishResult.Fail("direct-only requires a viable QUIC candidate", permanent: true);
            }
            var sealedOpen = crypto.Seal(RelayProtocol.EncodeOpen(_opt.Remote, requestDirect, mapped, strict, probe,
                requestDirect ? candidate : null, _network?.Announcement, datagrams, health));
            await ws.SendAsync(sealedOpen, true, ct).ConfigureAwait(false);

            var plainBuf = new byte[4096];
            var statusLen = await RecvSealedAsync(ws, crypto, plainBuf, ct).ConfigureAwait(false);
            if ((requestDirect || mapped != null) && statusLen > 0 && plainBuf[0] == QuicPath.OfferType)
            {
                await path!.ChooseAsync(candidate, plainBuf.AsMemory(0, statusLen), ws, crypto, ct);
                if (path.Data == null && !strict) _log.Info($"QUIC unavailable; using the paired {relay.Scheme.ToUpperInvariant()} tunnel");
                statusLen = await RecvSealedAsync(ws, crypto, plainBuf, ct).ConfigureAwait(false);
            }
            else if (mapped != null)
            {
                // Older Agent or no viable candidate. Release the STUN socket immediately.
                await path!.DisposeAsync();
            }
            if (candidate != null)
            {
                _routes.Record(candidate, path?.Data != null);
                _log.Debug($"direct attempt success={path?.Data != null} including pairing {System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0}ms");
            }
            if (statusLen <= 0)
            {
                crypto.Dispose();
                var why = ws.CloseStatusDescription;
                var hint = _opt.IsRelayMode
                    ? "agent closed during E2E handshake (check e2eToken)"
                    : why is "auth" || ws.CloseStatus == LinkClose.PolicyViolation
                        ? "server rejected session (check token)"
                        : $"server closed during handshake ({why ?? "no reason"})";
                return EstablishResult.Fail(hint, permanent: true);
            }

            if (!RelayProtocol.TryDecodeStatus(plainBuf.AsSpan(0, statusLen), out var status, out var msg))
            {
                crypto.Dispose();
                return EstablishResult.Fail("unexpected status frame", permanent: false);
            }

            if (status != RelayProtocol.StatusOk)
            {
                crypto.Dispose();
                var perm = status is RelayProtocol.StatusUnauthorized
                    or RelayProtocol.StatusForbidden
                    or RelayProtocol.StatusBadRequest;
                var label = _opt.IsRelayMode ? "agent rejected tunnel" : "server rejected tunnel";
                var detail = string.IsNullOrWhiteSpace(msg) ? $"{label}: status={status}" : msg;
                return EstablishResult.Fail(detail, permanent: perm);
            }

            var accepted = probe ? null : _network?.Negotiate(msg, confirmation: true);
            if (_network != null && !probe && accepted == null)
                throw new IOException("Agent did not confirm an allowed VeilNet route plan");
            if (strict && path?.Data == null)
            {
                crypto.Dispose();
                return EstablishResult.Fail("direct-only refused relay data path", permanent: true);
            }
            return EstablishResult.Success(crypto) with { Network = accepted, NetworkKeepAlive = networkKeepAlive };
        }
        catch
        {
            crypto?.Dispose();
            throw;
        }
    }

    private async Task RelayAsync(TcpClient local, IFrameLink ws, VeilCrypto crypto, CancellationToken ct)
    {
        await using var tcp = local.GetStream();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var a = PumpTcpToFramesAsync(tcp, ws, crypto, cts.Token);
        var b = PumpFramesToTcpAsync(ws, tcp, crypto, cts.Token);

        await Task.WhenAny(a, b).ConfigureAwait(false);
        cts.Cancel();
        try { await Task.WhenAll(Ignore(a), Ignore(b)).ConfigureAwait(false); }
        catch { /* ignore */ }

        try
        {
            await FrameIo.SafeCloseAsync(ws, LinkClose.NormalClosure, "done", ct)
                    .ConfigureAwait(false);
        }
        catch { /* ignore */ }
    }

    private async Task PumpTcpToFramesAsync(NetworkStream tcp, IFrameLink ws, VeilCrypto crypto, CancellationToken ct)
    {
        var buffer = new byte[Math.Min(_opt.BufferSize, crypto.IsPaddedV2 ? ushort.MaxValue : _opt.BufferSize)];
        try
        {
            while (!ct.IsCancellationRequested && ws.IsOpen)
            {
                var n = await tcp.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (n == 0) break;
                var sealedFrame = crypto.Seal(buffer.AsSpan(0, n));
                await ws.SendAsync(sealedFrame, true, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or WebSocketException or ObjectDisposedException or CryptographicException)
        {
            _log.Debug($"tcp→ws: {ex.Message}");
        }
    }

    private async Task PumpFramesToTcpAsync(IFrameLink ws, NetworkStream tcp, VeilCrypto crypto, CancellationToken ct)
    {
        var recvCap = Math.Max(_opt.BufferSize, 64 * 1024);
        var sealedBuf = new byte[recvCap + VeilCrypto.MaxFrameOverhead + 64];
        var plainBuf = new byte[recvCap];
        try
        {
            while (!ct.IsCancellationRequested && ws.IsOpen)
            {
                var result = await FrameIo.ReceiveFullMessageAsync(ws, sealedBuf, ct).ConfigureAwait(false);
                if (result.Closed)
                    break;
                if (result.Count == 0)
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

    private async Task DelayReconnect(CancellationToken ct)
    {
        _log.Info($"reconnect in {_opt.ReconnectDelay.TotalSeconds:0.#}s…");
        await Task.Delay(_opt.ReconnectDelay, ct).ConfigureAwait(false);
    }

    private static async Task<int> RecvSealedAsync(
        IFrameLink ws, VeilCrypto crypto, byte[] plainDst, CancellationToken ct)
    {
        var sealedBuf = new byte[plainDst.Length + VeilCrypto.MaxFrameOverhead + 64];
        var result = await FrameIo.ReceiveFullMessageAsync(ws, sealedBuf, ct).ConfigureAwait(false);
        if (result.Closed)
            return -1;
        if (result.Count == 0)
            return 0;
        return crypto.Open(sealedBuf.AsSpan(0, result.Count), plainDst);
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

    internal static IPEndPoint TcpBindEndpoint(string input)
    {
        var (host, port) = ParseLocal(input);
        var address = host switch
        {
            "" or "0.0.0.0" or "*" => IPAddress.Any,
            "127.0.0.1" or "localhost" => IPAddress.Loopback,
            _ => IPAddress.Parse(host)
        };
        return new IPEndPoint(address, port);
    }

    internal static (string host, int port) ParseLocal(string input)
    {
        input = input.Trim();
        if (int.TryParse(input, out var portOnly) && portOnly is >= 0 and <= 65535)
            return ("127.0.0.1", portOnly);

        if (input.StartsWith(':') && int.TryParse(input[1..], out var p2) && p2 is >= 0 and <= 65535)
            return ("127.0.0.1", p2);

        var idx = input.LastIndexOf(':');
        if (idx <= 0 || !int.TryParse(input[(idx + 1)..], out var p) || p is < 0 or > 65535)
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

    private readonly record struct EstablishResult(bool Ok, VeilCrypto? Crypto, string? Error, bool Permanent)
    {
        internal VeilNetPlan? Network { get; init; }
        internal bool NetworkKeepAlive { get; init; }
        public static EstablishResult Success(VeilCrypto crypto) => new(true, crypto, null, false);
        public static EstablishResult Fail(string error, bool permanent) => new(false, null, error, permanent);
    }
}

internal readonly record struct ProbeResult(bool Ok, string? Error)
{
    public static ProbeResult Success() => new(true, null);
    public static ProbeResult Fail(string error) => new(false, error);
}

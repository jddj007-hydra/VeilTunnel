using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.Quic;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// .NET 8 marks QUIC as preview. Keep the annotations local to this optional transport.
// All calls are gated on IsSupported; no libmsquic dependency for ordinary tunnels.
#pragma warning disable CA2252, CA1416
internal sealed class QuicPath : IAsyncDisposable
{
    private static readonly SslApplicationProtocol Alpn = new("veil-data-1");
    internal const byte OfferType = 0x41;
    private const byte SelectType = 0x42;
    private const int AttemptMs = 1500;
    private sealed record Offer(string Address, int Port, byte[] Pin, byte[] Ticket, bool Punch = false, bool Datagram = false);
    internal bool UseDatagrams { get; set; }

    private LocalQuicBridge? _bridge;
    private UdpPunch? _udp;
    private QuicConnection? _connection;
    private QuicStream? _stream;
    public IFrameLink? Data { get; private set; }
    public bool Punched => _udp != null;
    public bool Negotiated { get; private set; }
    public static bool Supported => QuicConnection.IsSupported && QuicListener.IsSupported;

    public static bool CanAttempt(string? address, string? token, Uri relay, bool insecure, bool datagram = false) =>
        RelayPolicy.CanCoordinate(relay, token, insecure)
        && IPAddress.TryParse(address, out var ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
        && !ip.IsIPv6Multicast && (datagram || Supported);

    public async Task<string?> DiscoverAsync(string? stun, string? token, Uri relay, bool insecure, CancellationToken ct)
    {
        if (StunBinding.Server(stun) is not { } server || !RelayPolicy.CanCoordinate(relay, token, insecure) || (!UseDatagrams && !Supported)) return null;
        _udp = await UdpPunch.CreateAsync(server, relay.IsLoopback, ct);
        return _udp?.Mapped.ToString();
    }

    public Task<string> CompareMappingAsync(string? stun, CancellationToken ct) =>
        _udp != null && StunBinding.Server(stun) is { } other
            ? _udp.CompareAsync(other, ct) : Task.FromResult("unknown");

    // Both the pin and the one-use ticket travel ONLY in the authenticated E2E session
    // that contains Open. There is no user/target selector on the UDP listener.
    public async Task OfferAsync(string bindAddress, IFrameLink control, VeilCrypto crypto, CancellationToken ct,
        IPEndPoint? peer = null)
    {
        if (UseDatagrams)
        {
            await OfferDatagramsAsync(bindAddress, control, crypto, ct, peer);
            return;
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=veil-session", key, HashAlgorithmName.SHA256);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        // Schannel requires a key container for TLS server credentials.
        using var windowsCert = OperatingSystem.IsWindows()
            ? new X509Certificate2(ephemeral.Export(X509ContentType.Pfx)) : null;
        var cert = windowsCert ?? ephemeral;
        QuicListener listener;
        try
        {
            listener = await QuicListener.ListenAsync(new QuicListenerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Parse(bindAddress), 0),
                ApplicationProtocols = [Alpn],
                ListenBacklog = 1,
                ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
                {
                    DefaultCloseErrorCode = 0, DefaultStreamErrorCode = 1,
                    MaxInboundBidirectionalStreams = 1, MaxInboundUnidirectionalStreams = 0,
                    IdleTimeout = TimeSpan.FromMinutes(2),
                    ServerAuthenticationOptions = new SslServerAuthenticationOptions
                    {
                        ApplicationProtocols = [Alpn], ServerCertificate = cert
                    }
                })
            }, ct);
        }
        catch (Exception ex) when (ex is QuicException or System.Net.Sockets.SocketException or PlatformNotSupportedException)
        {
            return; // No offer was sent. Ordinary paired relay.
        }

        await using var ownedListener = listener;
        var endpoint = _udp?.Mapped ?? listener.LocalEndPoint;
        var offer = new Offer(endpoint.Address.ToString(), endpoint.Port, cert.GetCertHash(HashAlgorithmName.SHA256),
            RandomNumberGenerator.GetBytes(32), _udp != null);
        await DecideAsync(offer, control, crypto, ct, stop => AcceptAsync(listener, offer.Ticket, peer, stop));
    }

    private async Task OfferDatagramsAsync(string bindAddress, IFrameLink control, VeilCrypto crypto,
        CancellationToken ct, IPEndPoint? peer)
    {
        QuicDatagramLink? helper = null;
        var ticket = RandomNumberGenerator.GetBytes(32);
        try
        {
            var ip = IPAddress.Parse(bindAddress);
            using var setup = CancellationTokenSource.CreateLinkedTokenSource(ct);
            setup.CancelAfter(TimeSpan.FromSeconds(3));
            helper = new QuicDatagramLink(true, new IPEndPoint(ip, 0));
            var (port, pin) = await helper.ListenAsync(ticket, setup.Token);
            var endpoint = _udp?.Mapped ?? new IPEndPoint(ip, port);
            var offer = new Offer(endpoint.Address.ToString(), endpoint.Port, pin, ticket, peer != null, true);
            await DecideAsync(offer, control, crypto, ct, async stop =>
            {
                if (peer != null)
                {
                    if (!await _udp!.ProbeAsync(peer, ticket, true, stop)) return;
                    _bridge = new LocalQuicBridge(_udp.External, new IPEndPoint(ip, port));
                }
                await helper.ConfirmAsync(null, null, stop);
                Data = helper;
                helper = null;
            });
        }
        catch (Exception ex) when (!Negotiated && !ct.IsCancellationRequested &&
            ex is IOException or System.ComponentModel.Win32Exception or OperationCanceledException) { }
        finally
        {
            CryptographicOperations.ZeroMemory(ticket);
            if (helper != null) await helper.DisposeAsync();
        }
    }

    private async Task DecideAsync(Offer offer, IFrameLink control, VeilCrypto crypto, CancellationToken ct,
        Func<CancellationToken, Task> acceptConnection)
    {
        Negotiated = true;
        using var decision = CancellationTokenSource.CreateLinkedTokenSource(ct);
        decision.CancelAfter(TimeSpan.FromSeconds(5));
        await SendAsync(control, crypto, RelayProtocol.EncodeJsonFrame(OfferType, offer), decision.Token);
        var choice = new byte[128];
        var readChoice = FrameIo.ReceiveBinaryMessageAsync(control, choice, decision.Token);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(decision.Token);
        attempt.CancelAfter(offer.Punch ? 3600 : AttemptMs + 400);
        var accept = acceptConnection(attempt.Token);
        try
        {
            if (await Task.WhenAny(readChoice, accept) == readChoice && !offer.Datagram) attempt.Cancel();
            try { await accept; }
            catch (OperationCanceledException) when (!decision.IsCancellationRequested) { }
            catch (QuicException ex) when (IsNetworkFailure(ex)) { }
            catch (SocketException) when (offer.Punch) { }
            catch (IOException) when (offer.Datagram) { }
            var length = await readChoice;
            var plain = new byte[128];
            if (crypto.Open(choice.AsSpan(0, length), plain) != 2 || plain[0] != SelectType || plain[1] > 1)
                throw new AuthenticationException("Invalid transport choice");
            if (plain[1] == 0)
                await DisposeAsync();
            else if (Data == null)
                throw new AuthenticationException("Direct transport not confirmed");
        }
        finally
        {
            decision.Cancel();
            try { await readChoice; } catch { /* already failed or canceled */ }
            CryptographicOperations.ZeroMemory(offer.Ticket);
        }
    }

    private async Task AcceptAsync(QuicListener listener, byte[] ticket, IPEndPoint? peer, CancellationToken ct)
    {
        if (peer != null)
        {
            if (!await _udp!.ProbeAsync(peer, ticket, true, ct)) return;
            _bridge = new LocalQuicBridge(_udp.External, listener.LocalEndPoint);
        }
        _connection = await listener.AcceptConnectionAsync(ct);
        _stream = await _connection.AcceptInboundStreamAsync(ct);
        var proof = new byte[32];
        await _stream.ReadExactlyAsync(proof, ct);
        if (!CryptographicOperations.FixedTimeEquals(ticket, proof))
            throw new AuthenticationException("Wrong QUIC session");
        await _stream.WriteAsync(new byte[] { 1 }, ct);
        Data = new WebSocketLink(WebSocket.CreateFromStream(_stream, true, null, TimeSpan.FromSeconds(20)));
    }

    public async Task ChooseAsync(string? address, ReadOnlyMemory<byte> frame, IFrameLink control,
        VeilCrypto crypto, CancellationToken ct)
    {
        Negotiated = true;
        if (!RelayProtocol.TryDecodeJsonFrame<Offer>(frame.Span, OfferType, out var offer, out _)
            || offer is not { Port: >= 1024 and <= 65535, Pin.Length: 32, Ticket.Length: 32 })
            throw new AuthenticationException("Invalid QUIC offer");

        // Static mode pins the configured IP. Dynamic offers are only accepted
        // after local STUN opt-in, then filtered and challenged in ProbeAsync.
        if ((offer.Datagram ? !UseDatagrams : !Supported) || !IPAddress.TryParse(offer.Address, out var bound) || offer.Punch != (_udp != null) ||
            (!offer.Punch && (address == "ipv6" ? !DirectIpv6.Public(bound) :
                !IPAddress.TryParse(address, out var allowed) || !bound.Equals(allowed))))
        {
            CryptographicOperations.ZeroMemory(offer.Ticket);
            await DisposeAsync();
            await SendAsync(control, crypto, new byte[] { SelectType, 0 }, ct);
            return;
        }

        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
        attempt.CancelAfter(offer.Punch ? 2900 : AttemptMs);
        try
        {
            var remote = new IPEndPoint(bound, offer.Port);
            if (_udp == null)
                await ConnectAsync(remote, offer, attempt.Token);
            else if (await _udp.ProbeAsync(remote, offer.Ticket, false, attempt.Token))
            {
                _bridge = new LocalQuicBridge(_udp.External, null);
                await ConnectAsync(_bridge.Endpoint, offer, attempt.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && attempt.IsCancellationRequested) { }
        catch (QuicException ex) when (IsNetworkFailure(ex)) { }
        catch (SocketException ex) when (offer.Punch || ex.SocketErrorCode is SocketError.HostUnreachable or
            SocketError.NetworkUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut) { }
        catch (Exception ex) when (offer.Datagram && ex is IOException or System.ComponentModel.Win32Exception) { }
        finally { CryptographicOperations.ZeroMemory(offer.Ticket); }

        ct.ThrowIfCancellationRequested();
        // Commit relay before waiting on native QUIC teardown.
        await SendAsync(control, crypto, new byte[] { SelectType, Data == null ? (byte)0 : (byte)1 }, ct);
        if (Data == null) await DisposeAsync();
    }

    private async Task ConnectAsync(IPEndPoint remote, Offer offer, CancellationToken ct)
    {
        if (offer.Datagram)
        {
            var helper = new QuicDatagramLink(false, remote);
            try { await helper.ConfirmAsync(offer.Ticket, offer.Pin, ct); }
            catch { await helper.DisposeAsync(); throw; }
            Data = helper;
            return;
        }
        var pending = QuicConnection.ConnectAsync(new QuicClientConnectionOptions
        {
            RemoteEndPoint = remote,
            DefaultCloseErrorCode = 0, DefaultStreamErrorCode = 1,
            MaxInboundBidirectionalStreams = 0, MaxInboundUnidirectionalStreams = 0,
            IdleTimeout = TimeSpan.FromMinutes(2),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = [Alpn], TargetHost = "veil-session",
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate != null && CryptographicOperations.FixedTimeEquals(
                        certificate.GetCertHash(HashAlgorithmName.SHA256), offer.Pin)
            }
        }, ct).AsTask();
        // MsQuic may still be draining a blackholed handshake after cancellation.
        // Bound the caller's wait independently of native shutdown. A late result
        // is never permitted to open a stream or send a session ticket.
        try { _connection = await pending.WaitAsync(ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _ = DisposeLateConnectionAsync(pending);
            throw;
        }
        _stream = await _connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct);
        await _stream.WriteAsync(offer.Ticket, ct);
        var ready = new byte[1];
        await _stream.ReadExactlyAsync(ready, ct);
        if (ready[0] != 1) throw new AuthenticationException("Invalid QUIC confirmation");
        Data = new WebSocketLink(WebSocket.CreateFromStream(_stream, false, null, TimeSpan.FromSeconds(20)));
    }

    private static async Task DisposeLateConnectionAsync(Task<QuicConnection> pending)
    {
        try
        {
            var late = await pending;
            await late.DisposeAsync();
        }
        catch (Exception ex) when (ex is OperationCanceledException or QuicException or
            SocketException or AuthenticationException or ObjectDisposedException) { }
    }

    private static bool IsNetworkFailure(QuicException ex) =>
        ex.QuicError is QuicError.ConnectionTimeout or QuicError.ConnectionRefused
            or QuicError.ConnectionIdle;

    private static async Task SendAsync(IFrameLink ws, VeilCrypto crypto, byte[] plain, CancellationToken ct) =>
        await ws.SendAsync(crypto.Seal(plain), true, ct);

    // Relay owns the authorization lease even after upgrade. Only liveness bytes
    // cross relay. Losing this session or its heartbeat stops the data pumps.
    public static async Task WatchAsync(IFrameLink control, CancellationTokenSource session)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
        var read = ReadAsync(control, stop.Token);
        var beat = BeatAsync(control, stop.Token);
        await Task.WhenAny(read, beat);
        session.Cancel();
        stop.Cancel();
        try { await Task.WhenAll(read, beat); }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException or ObjectDisposedException) { }
    }

    private static async Task ReadAsync(IFrameLink ws, CancellationToken ct)
    {
        var buf = new byte[1];
        while (!ct.IsCancellationRequested)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(35));
            var msg = await ws.ReceiveAsync(buf.AsMemory(), deadline.Token);
            if (msg.Closed || !msg.EndOfMessage || msg.Count != 1 || buf[0] != 0)
                return;
        }
    }

    private static async Task BeatAsync(IFrameLink ws, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
        while (await timer.WaitForNextTickAsync(ct))
            await ws.SendAsync(new byte[1], true, ct);
    }

    public async ValueTask DisposeAsync()
    {
        if (Data != null) await Data.DisposeAsync();
        Data = null;
        var stream = _stream;
        var connection = _connection;
        _stream = null;
        _connection = null;
        try
        {
            if (stream != null) await stream.DisposeAsync();
        }
        finally
        {
            try { if (connection != null) await connection.DisposeAsync(); }
            finally
            {
                try { if (_bridge != null) await _bridge.DisposeAsync(); }
                finally
                {
                    _bridge = null;
                    _udp?.Dispose();
                    _udp = null;
                }
            }
        }
    }
}
#pragma warning restore CA2252, CA1416

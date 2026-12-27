using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;

namespace Veil.Server.Relay;

public sealed class NativeRelayOptions
{
    public string? Tcp { get; set; }
    public string? Tls { get; set; }
    public string? Quic { get; set; }
    public string? Certificate { get; set; }
    public string? PrivateKey { get; set; }
    public int MaxConnections { get; set; } = 512;
}

#pragma warning disable CA2252, CA1416
internal sealed class NativeRelayService(
    IOptionsMonitor<VeilRelayOptions> options, VeilRelayRegistry registry,
    ILogger<VeilRelayMiddleware> logger) : BackgroundService
{
    private readonly VeilRelayMiddleware _handler = new(_ => Task.CompletedTask, options, registry, logger);
    // Actual bindings, including dynamic ports selected atomically by the OS.
    internal System.Collections.Concurrent.ConcurrentDictionary<string, IPEndPoint> Endpoints { get; } = new();
    private readonly HashSet<Task> _running = [];
    private SemaphoreSlim _slots = null!;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.CurrentValue.Native is not { } config) return;
        if (config.MaxConnections is < 1 or > 65536) throw new ArgumentException("Invalid Native.MaxConnections");
        using var capacity = _slots = new SemaphoreSlim(config.MaxConnections);
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        using var source = config.Tls != null || config.Quic != null
            ? X509Certificate2.CreateFromPemFile(config.Certificate!, config.PrivateKey!) : null;

        using var windowsCert = OperatingSystem.IsWindows() && source != null
#if NET9_0_OR_GREATER
            ? X509CertificateLoader.LoadPkcs12(source.Export(X509ContentType.Pfx), (string?)null) : null;
#else
            ? new X509Certificate2(source.Export(X509ContentType.Pfx)) : null;
#endif
        var cert = windowsCert ?? source;
        var servers = new List<Task>();
        if (config.Tcp != null) servers.Add(ListenTcpAsync(config.Tcp, null, shutdown.Token));
        if (config.Tls != null) servers.Add(ListenTcpAsync(config.Tls, cert!, shutdown.Token));
        if (config.Quic != null) servers.Add(ListenQuicAsync(config.Quic, cert!, shutdown.Token));
        if (servers.Count == 0) return;
        try { await Task.WhenAny(servers); }
        finally
        {
            shutdown.Cancel();
            try { await Task.WhenAll(servers); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
            finally
            {
                Task[] tasks;
                lock (_running) tasks = _running.ToArray();
                await Task.WhenAll(tasks);
            }
        }
    }

    private void Dispatch(Func<Task> serve, Action reject)
    {
        if (!_slots.Wait(0)) { reject(); return; }
        async Task GuardAsync()
        {
            try { await serve(); }
            catch (OperationCanceledException) { }
            catch (Exception ex) { logger.LogDebug(ex, "Native relay session ended"); }
            finally { _slots.Release(); }
        }
        var job = GuardAsync();
        lock (_running) _running.Add(job);
        _ = job.ContinueWith(done => { lock (_running) _running.Remove(done); },
            CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private async Task ListenTcpAsync(string bind, X509Certificate2? cert, CancellationToken ct)
    {
        using var listener = new TcpListener(IPEndPoint.Parse(bind));
        listener.Start(128);
        Endpoints[cert == null ? "tcp" : "tls"] = (IPEndPoint)listener.LocalEndpoint;
        logger.LogInformation("Relay {Transport} on {Address}", cert == null ? "TCP" : "TLS", listener.LocalEndpoint);
        while (!ct.IsCancellationRequested)
        {
            var tcp = await listener.AcceptTcpClientAsync(ct);
            Dispatch(async () =>
            {
                using var owned = tcp;
                tcp.NoDelay = true;
                var ip = ((IPEndPoint)tcp.Client.RemoteEndPoint!).Address.ToString();
                Stream stream = tcp.GetStream();
                if (cert != null)
                {
                    var tls = new SslStream(stream);
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(options.CurrentValue.HandshakeTimeout);
                    try
                    {
                        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = cert, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                        }, timeout.Token);
                    }
                    catch { await tls.DisposeAsync(); throw; }
                    stream = tls;
                }
                await _handler.ServeAsync(new StreamLink(stream), ip, ct);
            }, tcp.Dispose);
        }
    }

    private async Task ListenQuicAsync(string bind, X509Certificate2 cert, CancellationToken ct)
    {
        if (!QuicListener.IsSupported) throw new PlatformNotSupportedException("QUIC relay unavailable");
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = IPEndPoint.Parse(bind),
            ApplicationProtocols = [QuicRelay.Alpn],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultCloseErrorCode = 0, DefaultStreamErrorCode = 1,
                MaxInboundBidirectionalStreams = 64, MaxInboundUnidirectionalStreams = 0,
                IdleTimeout = TimeSpan.FromMinutes(2),
                ServerAuthenticationOptions = new SslServerAuthenticationOptions
                {
                    ApplicationProtocols = [QuicRelay.Alpn], ServerCertificate = cert
                }
            })
        }, ct);
        Endpoints["quic"] = listener.LocalEndPoint;
        logger.LogInformation("Relay QUIC on {Address}", listener.LocalEndPoint);
        while (!ct.IsCancellationRequested)
        {
            QuicConnection conn;
            try { conn = await listener.AcceptConnectionAsync(ct); }
            catch (Exception ex) when (ex is AuthenticationException or QuicException && !ct.IsCancellationRequested)
            {
                logger.LogDebug(ex, "Rejected QUIC handshake");
                continue;
            }
            Dispatch(async () =>
            {
                await using var owned = conn;
                var ip = conn.RemoteEndPoint.Address.ToString();
                using var first = CancellationTokenSource.CreateLinkedTokenSource(ct);
                first.CancelAfter(options.CurrentValue.HandshakeTimeout);
                var token = first.Token;
                while (!ct.IsCancellationRequested)
                {
                    var stream = await conn.AcceptInboundStreamAsync(token);
                    token = ct;
                    Dispatch(() => _handler.ServeAsync(new StreamLink(stream), ip, ct), stream.Dispose);
                }
            }, () => _ = conn.DisposeAsync());
        }
    }
}
#pragma warning restore CA2252, CA1416

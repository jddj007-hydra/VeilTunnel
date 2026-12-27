using System.Net;
using System.Net.Quic;
using System.Net.Security;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

#pragma warning disable CA2252, CA1416
internal static class QuicRelay
{
    internal static readonly SslApplicationProtocol Alpn = new("veil-relay-1");

    // Share only the authenticated TLS transport. Each logical stream performs the
    // full Veil handshake, admission, pairing and revocation independently.
    private sealed class Entry(QuicConnection connection)
    {
        public readonly QuicConnection Connection = connection;
        public int Users;
    }

    private static readonly object Gate = new();
    private static readonly Dictionary<(Uri, bool), Entry> Active = new();

    internal static int ActiveStreams(Uri uri, bool insecure)
    {
        lock (Gate) return Active.GetValueOrDefault((uri, insecure))?.Users ?? 0;
    }

    internal static async Task<IFrameLink> DialAsync(Uri uri, SslClientAuthenticationOptions tls, bool insecure, CancellationToken ct)
    {
        if (!QuicConnection.IsSupported) throw new PlatformNotSupportedException("QUIC relay unavailable");
        var key = (uri, insecure);
        Entry? lease;
        lock (Gate)
        {
            if (Active.TryGetValue(key, out lease)) lease.Users++;
        }

        if (lease == null)
        {
            tls.ApplicationProtocols = [Alpn];
            var connection = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
            {
                RemoteEndPoint = IPAddress.TryParse(uri.IdnHost, out var ip)
                    ? new IPEndPoint(ip, uri.Port) : new DnsEndPoint(uri.IdnHost, uri.Port),
                ClientAuthenticationOptions = tls, DefaultCloseErrorCode = 0, DefaultStreamErrorCode = 1,
                MaxInboundBidirectionalStreams = 0, MaxInboundUnidirectionalStreams = 0,
                IdleTimeout = TimeSpan.FromMinutes(2)
            }, ct);
            lock (Gate)
            {
                // Simultaneous first callers can independently own their new transports.
                lease = new Entry(connection) { Users = 1 };
                Active.TryAdd(key, lease);
            }
        }
        async ValueTask Release(bool failed)
        {
            bool last;
            lock (Gate)
            {
                last = --lease.Users == 0;
                if ((failed || last) && Active.GetValueOrDefault(key) == lease) Active.Remove(key);
            }
            if (last) await lease.Connection.DisposeAsync();
        }
        try
        {
            var stream = await lease.Connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct);
            return new StreamLink(stream, () => Release(false));
        }
        catch { await Release(true); throw; }
    }
}
#pragma warning restore CA2252, CA1416

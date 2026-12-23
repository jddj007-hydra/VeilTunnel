using System.Net;
using System.Net.Sockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// System.Net.Quic owns its UDP sockets. Terminate its datagram path on loopback,
// keeping the original connected STUN socket for every packet sent across NAT.
// Neither socket is a general-purpose forwarder. Each has exactly one peer.
internal sealed class LocalQuicBridge : IAsyncDisposable
{
    private readonly Socket _local = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _run;
    public IPEndPoint Endpoint { get; }

    public LocalQuicBridge(Socket external, IPEndPoint? listener)
    {
        try
        {
            _local.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Endpoint = (IPEndPoint)_local.LocalEndPoint!;
            if (listener != null) _local.Connect(listener);
            _run = RunAsync(external, listener == null);
        }
        catch
        {
            _local.Dispose();
            _stop.Dispose();
            throw;
        }
    }

    private async Task RunAsync(Socket external, bool client)
    {
        var ct = _stop.Token;
        try
        {
            if (client)
            {
                // MsQuic allocates a local port on connect. Pin the first loopback
                // QUIC Initial before delivering any peer datagrams to that port.
                var first = new byte[65536];
                while (true)
                {
                    var result = await _local.ReceiveFromAsync(first, SocketFlags.None, Endpoint, ct);
                    if (result.RemoteEndPoint is not IPEndPoint source || !source.Address.Equals(IPAddress.Loopback)
                        || result.ReceivedBytes < 1200 || (first[0] & 0xc0) != 0xc0) continue;
                    _local.Connect(source);
                    await external.SendAsync(first.AsMemory(0, result.ReceivedBytes), SocketFlags.None, ct);
                    break;
                }
            }

            var outbound = CopyAsync(_local, external, false, ct);
            var inbound = CopyAsync(external, _local, true, ct);
            var keepAlive = KeepAliveAsync(external, ct);
            await Task.WhenAny(outbound, inbound, keepAlive);
            _stop.Cancel();
            await Task.WhenAll(outbound, inbound, keepAlive);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException) { /* QUIC detects path loss via its own timeout. */ }
    }

    private static async Task CopyAsync(Socket from, Socket to, bool inbound, CancellationToken ct)
    {
        var buffer = new byte[65536];
        while (true)
        {
            var n = await from.ReceiveAsync(buffer, SocketFlags.None, ct);
            // Ignore single-byte keepalives and late role proofs.
            if (inbound && (n < 5 || (n == 33 && buffer[0] == 0))) continue;
            await to.SendAsync(buffer.AsMemory(0, n), SocketFlags.None, ct);
        }
    }

    private static async Task KeepAliveAsync(Socket external, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(12));
        var marker = new byte[1];
        while (await timer.WaitForNextTickAsync(ct))
            await external.SendAsync(marker, SocketFlags.None, ct);
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        try { await _run; }
        finally
        {
            _local.Dispose();
            _stop.Dispose();
        }
    }
}

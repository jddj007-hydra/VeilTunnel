using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// A single Internet-facing UDP socket per authorized tunnel, from STUN until teardown.
internal sealed class UdpPunch : IDisposable
{
    private readonly IPEndPoint _server;
    private readonly bool _loopbackRelay;
    internal Socket External { get; } = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    internal IPEndPoint Mapped { get; private set; } = null!;

    private UdpPunch(IPEndPoint server, bool loopbackRelay)
    {
        _server = server;
        _loopbackRelay = loopbackRelay;
    }

    internal static async Task<UdpPunch?> CreateAsync(IPEndPoint server, bool loopbackRelay, CancellationToken ct)
    {
        UdpPunch? path = null;
        try
        {
            path = new UdpPunch(server, loopbackRelay);
            path.External.Bind(new IPEndPoint(IPAddress.Any, 0));
            var mapped = await StunBinding.DiscoverAsync(path.External, server, ct);
            if (mapped == null || !StunBinding.Allowed(mapped, server, loopbackRelay)) return null;
            path.Mapped = mapped;
            var owned = path;
            path = null;
            return owned;
        }
        catch (SocketException) when (!ct.IsCancellationRequested) { return null; }
        finally { path?.Dispose(); }
    }

    // Compare observations only. The second server can never select a peer or replace Mapped.
    internal async Task<string> CompareAsync(IPEndPoint other, CancellationToken ct)
    {
        if (other.Equals(_server)) return "unknown";
        try
        {
            var observed = await StunBinding.DiscoverAsync(External, other, ct);
            if (observed == null || !StunBinding.Allowed(observed, other, _loopbackRelay)) return "unknown";
            return observed.Equals(Mapped) ? "same" : "different";
        }
        catch (SocketException) when (!ct.IsCancellationRequested) { return "unknown"; }
    }

    // The one-use ticket stays inside the sealed relay exchange and authenticated QUIC
    // stream. Only role-specific proofs are visible on UDP. Never echo arbitrary bytes.
    internal async Task<bool> ProbeAsync(IPEndPoint peer, byte[] ticket, bool agent, CancellationToken ct)
    {
        if (!StunBinding.Allowed(peer, _server, _loopbackRelay) || peer.Equals(Mapped)) return false;
        // Connected UDP filters foreign tuples in the kernel, including late STUN replies.
        await External.ConnectAsync(peer, ct);
        byte[] clientHello = [0, .. HMACSHA256.HashData(ticket, "veil/udp/client/1"u8)];
        byte[] agentHello = [0, .. HMACSHA256.HashData(ticket, "veil/udp/agent/1"u8)];
        byte[] confirmed = [0, .. HMACSHA256.HashData(ticket, "veil/udp/confirmed/1"u8)];
        var buffer = new byte[2048];
        for (int i = 0; i < 10; i++)
        {
            ct.ThrowIfCancellationRequested();
            await External.SendAsync(agent ? agentHello : clientHello, SocketFlags.None, ct);
            using var tick = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tick.CancelAfter(120);
            try
            {
                while (true)
                {
                    var n = await External.ReceiveAsync(buffer, SocketFlags.None, tick.Token);
                    if (!CryptographicOperations.FixedTimeEquals(buffer.AsSpan(0, n), agent ? clientHello : confirmed))
                        continue;
                    if (agent)
                    {
                        // Client only starts QUIC after the Agent has heard its proof.
                        for (int k = 0; k < 3; k++)
                            await External.SendAsync(confirmed, SocketFlags.None, ct);
                    }
                    return true;
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        }
        return false;
    }

    public void Dispose() => External.Dispose();
}

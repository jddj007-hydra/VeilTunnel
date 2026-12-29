#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class PacketPump
{
    // Opt in locally for short relay stalls. Longer bursts can suffer more loss.
    private const int RelayBurstWaitMs = 16;
    internal static readonly TimeSpan RelayProbeInterval = TimeSpan.FromSeconds(10);

    internal static string Mode(QuicPath path) => path.Data == null ? "relay" :
        path.Data is QuicDatagramLink ? (path.Punched ? "QUIC punched DATAGRAM" : "QUIC direct DATAGRAM") :
        path.Punched ? "QUIC punched stream" : "QUIC direct stream";

    internal static Task RunAsync(IPacketDevice device, VeilNetPlan plan, IFrameLink control,
        QuicPath path, VeilCrypto crypto, CancellationToken ct, Action<string> report,
        TimeSpan relayKeepAlive = default)
    {
        var direct = path.Data;
        return DirectPacketPump.RunAsync(device, plan, direct ?? control, crypto, ct, report,
            burstWaitMs: direct == null && plan.EnableRelayBurstWait ? RelayBurstWaitMs : 0,
            relayKeepAlive: direct == null ? relayKeepAlive : default,
            watch: direct == null ? null : lifetime => QuicPath.WatchAsync(control, lifetime));
    }
}

using System.Buffers;
using System.Threading.Channels;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class PacketPump
{
    internal static string Mode(QuicPath path) => path.Data == null ? "relay" :
        path.Punched ? "QUIC punched stream" : "QUIC direct stream";

    internal static async Task RunAsync(IPacketDevice device, VeilNetPlan plan, IFrameLink control,
        QuicPath path, VeilCrypto crypto, CancellationToken ct)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stop = lifetime.Token;
        var data = path.Data ?? control;
        var outbound = Channel.CreateBounded<(byte[] Packet, int Length)>(new BoundedChannelOptions(64)
            { SingleReader = true, SingleWriter = true });
        var pool = ArrayPool<byte>.Shared;

        void ReadDevice()
        {
            var buffer = new byte[65535];
            while (!stop.IsCancellationRequested)
            {
                int n = device.Read(buffer, stop);
                if (!plan.Allows(buffer.AsSpan(0, n), false)) continue;
                var packet = pool.Rent(n);
                buffer.AsSpan(0, n).CopyTo(packet);
                if (!outbound.Writer.TryWrite((packet, n))) pool.Return(packet, true);
            }
        }

        async Task Send()
        {
            await foreach (var (packet, length) in outbound.Reader.ReadAllAsync(stop))
            {
                try
                {
                    await data.SendAsync(crypto.Seal(packet.AsSpan(0, length)), true, stop);
                }
                finally { pool.Return(packet, true); }
            }
        }

        async Task Receive()
        {
            byte[] encrypted = new byte[plan.Mtu + VeilCrypto.NonceLen + VeilCrypto.TagLen];
            byte[] packet = new byte[plan.Mtu];
            while (!stop.IsCancellationRequested)
            {
                var frame = await FrameIo.ReceiveFullMessageAsync(data, encrypted, stop);
                if (frame.Closed) return;
                var size = crypto.Open(encrypted.AsSpan(0, frame.Count), packet);
                if (plan.Allows(packet.AsSpan(0, size), true)) device.Write(packet, size);
            }
        }

        var tasks = new List<Task>
        {
            Task.Factory.StartNew(ReadDevice, stop, TaskCreationOptions.LongRunning, TaskScheduler.Default),
            Send(), Receive()
        };
        if (path.Data != null) tasks.Add(QuicPath.WatchAsync(control, lifetime));
        await Task.WhenAny(tasks);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { while (outbound.Reader.TryRead(out var entry)) pool.Return(entry.Packet, true); }
    }
}

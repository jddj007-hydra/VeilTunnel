using System.Security.Cryptography;
using System.Threading.Channels;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal sealed class PacketStats
{
    private long _sent, _received, _sentBytes, _receivedBytes;
    internal long InvalidOutbound, InvalidInbound, QueueFull, DeviceBusy;

    internal void Sent(int size)
    {
        Interlocked.Increment(ref _sent);
        Interlocked.Add(ref _sentBytes, size);
    }

    internal void Received(int size)
    {
        Interlocked.Increment(ref _received);
        Interlocked.Add(ref _receivedBytes, size);
    }

    public override string ToString() =>
        $"txPackets={Interlocked.Read(ref _sent)} txBytes={Interlocked.Read(ref _sentBytes)} " +
        $"rxPackets={Interlocked.Read(ref _received)} rxBytes={Interlocked.Read(ref _receivedBytes)} " +
        $"dropOutbound={Interlocked.Read(ref InvalidOutbound)} dropInbound={Interlocked.Read(ref InvalidInbound)} " +
        $"queueFull={Interlocked.Read(ref QueueFull)} deviceBusy={Interlocked.Read(ref DeviceBusy)}";
}

internal static class PacketPump
{
    internal static string Mode(QuicPath path) => path.Data == null ? "relay" :
        path.Data is QuicDatagramLink ? (path.Punched ? "QUIC punched DATAGRAM" : "QUIC direct DATAGRAM") :
        path.Punched ? "QUIC punched stream" : "QUIC direct stream";

    internal static async Task RunAsync(IPacketDevice device, VeilNetPlan plan, IFrameLink control,
        QuicPath path, VeilCrypto crypto, CancellationToken ct, Action<string> report)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stop = lifetime.Token;
        var data = path.Data ?? control;
        // DATAGRAM uses QUIC TLS and packet numbers directly. The ordered Veil
        // frame counter is only valid for streams and must not reject reordered IP.
        bool datagrams = data is QuicDatagramLink;
        using var interrupt = datagrams ? stop.Register(data.Abort) : default;
        var stats = new PacketStats();
        int capacity = plan.SendQueueCapacity;
        var outbound = Channel.CreateBounded<(byte[] Packet, int Length)>(new BoundedChannelOptions(capacity)
            { SingleReader = true, SingleWriter = true });
        // Each buffer has exactly one owner. Read the TUN directly into the next
        // slot, then give it back only after SendAsync has finished with it.
        var available = Channel.CreateBounded<byte[]>(capacity);
        // Only the reader grows this list. An idle link needs one buffer,
        // a busy one at most capacity in flight and one extra for the next read.
        var buffers = new List<byte[]>(capacity + 1);
        byte[] Allocate()
        {
            var packet = new byte[plan.Mtu + 1]; // truncated oversized frames fail validation
            buffers.Add(packet);
            return packet;
        }

        void ReadDevice()
        {
            var buffer = Allocate();
            while (!stop.IsCancellationRequested)
            {
                int n = device.Read(buffer, stop);
                if (!plan.Allows(buffer.AsSpan(0, n), false))
                {
                    Interlocked.Increment(ref stats.InvalidOutbound);
                    continue;
                }
                if (!available.Reader.TryRead(out var next))
                {
                    if (buffers.Count == capacity + 1)
                    {
                        Interlocked.Increment(ref stats.QueueFull);
                        continue;
                    }
                    next = Allocate();
                }
                if (!outbound.Writer.TryWrite((buffer, n))) throw new InvalidOperationException("IP queue accounting");
                buffer = next;
            }
        }

        async Task Send()
        {
            byte[] encrypted = datagrams ? [] : new byte[plan.Mtu + VeilCrypto.NonceLen + VeilCrypto.TagLen];
            await foreach (var (packet, length) in outbound.Reader.ReadAllAsync(stop))
            {
                if (datagrams) await data.SendAsync(packet.AsMemory(0, length), true, stop);
                else
                {
                    int sealedSize = crypto.SealInto(packet.AsSpan(0, length), encrypted);
                    await data.SendAsync(encrypted.AsMemory(0, sealedSize), true, stop);
                }
                stats.Sent(length);
                if (!available.Writer.TryWrite(packet)) throw new InvalidOperationException("IP buffer accounting");
            }
        }

        async Task Receive()
        {
            byte[] encrypted = datagrams ? [] : new byte[plan.Mtu + VeilCrypto.NonceLen + VeilCrypto.TagLen];
            byte[] packet = new byte[plan.Mtu];
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var frame = await FrameIo.ReceiveFullMessageAsync(data, datagrams ? packet : encrypted, stop);
                    if (frame.Closed) return;
                    var size = datagrams ? frame.Count : crypto.Open(encrypted.AsSpan(0, frame.Count), packet);
                    if (!plan.Allows(packet.AsSpan(0, size), true)) Interlocked.Increment(ref stats.InvalidInbound);
                    else if (!device.Write(packet, size)) Interlocked.Increment(ref stats.DeviceBusy);
                    else stats.Received(size);
                }
            }
            finally { CryptographicOperations.ZeroMemory(packet); }
        }

        async Task Report()
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
            while (await timer.WaitForNextTickAsync(stop)) report($"VeilNet stats {stats}");
        }

        var tasks = new List<Task>
        {
            Task.Factory.StartNew(ReadDevice, stop, TaskCreationOptions.LongRunning, TaskScheduler.Default),
            Send(), Receive(), Report()
        };
        if (path.Data != null) tasks.Add(QuicPath.WatchAsync(control, lifetime));
        await Task.WhenAny(tasks);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            foreach (var b in buffers) CryptographicOperations.ZeroMemory(b);
            report($"VeilNet final {stats} readBuffers={buffers.Count}");
        }
    }
}

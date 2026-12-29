using System.Diagnostics;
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
    internal long InvalidOutbound, InvalidInbound, QueueFull, DeviceBusy, QueueWaits, QueueResumed;
    internal long SentPackets => Interlocked.Read(ref _sent);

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
        $"txPackets={SentPackets} txBytes={Interlocked.Read(ref _sentBytes)} " +
        $"rxPackets={Interlocked.Read(ref _received)} rxBytes={Interlocked.Read(ref _receivedBytes)} " +
        $"dropOutbound={Interlocked.Read(ref InvalidOutbound)} dropInbound={Interlocked.Read(ref InvalidInbound)} " +
        $"queueFull={Interlocked.Read(ref QueueFull)} deviceBusy={Interlocked.Read(ref DeviceBusy)} " +
        $"queueWaits={Interlocked.Read(ref QueueWaits)} queueResumed={Interlocked.Read(ref QueueResumed)}";
}

// One TUN reader rents buffers and one sender returns them. Only the dedicated
// reader may wait. All full-queue reads in a burst share one time budget.
internal sealed class PacketBufferPool(VeilNetPlan plan, PacketStats stats, int burstWaitMs) : IDisposable
{
    // Only the dedicated device reader waits here. Signal it from the
    // sender without scheduling another thread-pool work item.
    private readonly Channel<byte[]> _returned = Channel.CreateBounded<byte[]>(
        new BoundedChannelOptions(plan.SendQueueCapacity)
            { SingleReader = true, SingleWriter = true, AllowSynchronousContinuations = true });
    private readonly List<byte[]> _allocated = new(plan.SendQueueCapacity + 1);
    private long? _fullSince;
    private bool _budgetSpent;

    public int Count => _allocated.Count;

    public byte[]? Rent(CancellationToken stop)
    {
        if (!_returned.Reader.TryRead(out var buffer)) return RentSlow(stop);
        // Re-arm after the sender has drained at least half of the backlog.
        if (_fullSince.HasValue && _returned.Reader.Count >= plan.SendQueueCapacity / 2)
        {
            _fullSince = null;
            _budgetSpent = false;
        }
        return buffer;
    }

    private byte[]? RentSlow(CancellationToken stop)
    {
        // The reader holds one extra buffer while the configured slots are in use.
        if (Count <= plan.SendQueueCapacity)
        {
            var buffer = new byte[plan.Mtu + 1]; // reject truncated oversized frames
            _allocated.Add(buffer);
            return buffer;
        }
        if (burstWaitMs > 0 && !_budgetSpent)
        {
            _fullSince ??= Stopwatch.GetTimestamp();
            double remaining = burstWaitMs - Stopwatch.GetElapsedTime(_fullSince.Value).TotalMilliseconds;
            if (remaining > 0)
            {
                Interlocked.Increment(ref stats.QueueWaits);
                // Wait for readiness, never for a consuming read. If the timer
                // wins, the next return clears this one waiter without losing
                // a buffer. No more waits are armed until the backlog drains.
                var ready = _returned.Reader.WaitToReadAsync().AsTask();
                if (ready.Wait((int)Math.Ceiling(remaining), stop) && _returned.Reader.TryRead(out var buffer))
                {
                    Interlocked.Increment(ref stats.QueueResumed);
                    return buffer;
                }
            }
            // A timed-out wait consumes the window even if the OS timer fired early.
            _budgetSpent = true;
        }
        Interlocked.Increment(ref stats.QueueFull);
        return null;
    }

    public void Return(byte[] buffer)
    {
        if (!_returned.Writer.TryWrite(buffer)) throw new InvalidOperationException("IP buffer accounting");
    }

    public void Dispose()
    {
        foreach (var buffer in _allocated) CryptographicOperations.ZeroMemory(buffer);
    }
}

internal static class PacketPump
{
    // Opt in locally for short relay stalls. Longer bursts can suffer more loss.
    private const int RelayBurstWaitMs = 16;
    internal static readonly TimeSpan RelayProbeInterval = TimeSpan.FromSeconds(10);

    internal static string Mode(QuicPath path) => path.Data == null ? "relay" :
        path.Data is QuicDatagramLink ? (path.Punched ? "QUIC punched DATAGRAM" : "QUIC direct DATAGRAM") :
        path.Punched ? "QUIC punched stream" : "QUIC direct stream";

    internal static async Task RunAsync(IPacketDevice device, VeilNetPlan plan, IFrameLink control,
        QuicPath path, VeilCrypto crypto, CancellationToken ct, Action<string> report,
        TimeSpan relayKeepAlive = default)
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
        bool keepAlive = relayKeepAlive > TimeSpan.Zero && path.Data == null;
        // Reserve one slot for a probe without taking a buffer from the TUN reader.
        var outbound = Channel.CreateBounded<(byte[] Packet, int Length)>(
            new BoundedChannelOptions(keepAlive ? capacity + 1 : capacity)
                { SingleReader = true, SingleWriter = !keepAlive });
        int burstWaitMs = plan.EnableRelayBurstWait && path.Data == null ? RelayBurstWaitMs : 0;
        using var buffers = new PacketBufferPool(plan, stats, burstWaitMs);

        void ReadDevice()
        {
            var buffer = buffers.Rent(stop)!; // first rent always allocates
            while (!stop.IsCancellationRequested)
            {
                int n = device.Read(buffer, stop);
                if (!plan.Allows(buffer.AsSpan(0, n), false))
                {
                    Interlocked.Increment(ref stats.InvalidOutbound);
                    continue;
                }
                var next = buffers.Rent(stop);
                if (next == null) continue;
                if (!outbound.Writer.TryWrite((buffer, n))) throw new InvalidOperationException("IP queue accounting");
                buffer = next;
            }
        }

        async Task Send()
        {
            byte[] encrypted = datagrams ? [] : new byte[plan.Mtu + VeilCrypto.MaxFrameOverhead];
            await foreach (var (packet, length) in outbound.Reader.ReadAllAsync(stop))
            {
                if (length == 0)
                {
                    // Force QUIC to check reachability without advancing the E2E
                    // stream counter. The negotiated relay consumes this frame.
                    await control.SendAsync(ReadOnlyMemory<byte>.Empty, true, stop);
                    continue;
                }
                if (datagrams) await data.SendAsync(packet.AsMemory(0, length), true, stop);
                else
                {
                    int sealedSize = crypto.SealInto(packet.AsSpan(0, length), encrypted);
                    await data.SendAsync(encrypted.AsMemory(0, sealedSize), true, stop);
                }
                stats.Sent(length);
                buffers.Return(packet);
            }
        }

        async Task KeepAlive(TimeSpan interval)
        {
            using var timer = new PeriodicTimer(interval);
            long previous = 0;
            while (await timer.WaitForNextTickAsync(stop))
            {
                long sent = stats.SentPackets;
                if (sent == previous && outbound.Reader.Count == 0)
                    outbound.Writer.TryWrite((Array.Empty<byte>(), 0));
                previous = sent;
            }
        }

        async Task Receive()
        {
            byte[] encrypted = datagrams ? [] : new byte[plan.Mtu + VeilCrypto.MaxFrameOverhead];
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
        if (keepAlive) tasks.Add(KeepAlive(relayKeepAlive));
        await Task.WhenAny(tasks);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            report($"VeilNet final {stats} readBuffers={buffers.Count}");
        }
    }
}

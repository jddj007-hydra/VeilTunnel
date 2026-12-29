using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;
#if VEIL_SERVER_CORE
using Veil.Core;
#endif

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

internal sealed class PacketStats
{
    private long _sent, _received, _sentBytes, _receivedBytes;
    internal long InvalidOutbound, InvalidInbound, QueueFull, DeviceBusy, QueueWaits, QueueResumed, FlowReplaced;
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
        $"flowReplaced={Interlocked.Read(ref FlowReplaced)} " +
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

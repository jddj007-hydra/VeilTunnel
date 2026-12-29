using System.Diagnostics;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

// One sender per tunnel. The monotonic clock accounts for every inner IP
// byte. Late timers may recover at most 8 ms. At most one MTU may be in
// debt, so a new small packet need not wait for the next full-sized one.
internal sealed class PacketPacer(int kbps, PacketQueue queue) : IDisposable
{
    private readonly long _bytesPerSecond = 125L * kbps;
    private readonly Timer _wake = new(_ => queue.Wake(), null, Timeout.Infinite, Timeout.Infinite);
    private long _due;

    internal int Budget() => Budget(Stopwatch.GetTimestamp());

    internal int Budget(long now)
    {
        long frequency = Stopwatch.Frequency;
        if (now < _due)
            return -(int)(((_due - now) * _bytesPerSecond + frequency - 1) / frequency);
        _due = Math.Max(_due, now - frequency / 125);
        return (int)((now - _due) * _bytesPerSecond / frequency) + 1;
    }

    internal void Charge(int bytes) =>
        _due += (bytes * Stopwatch.Frequency + _bytesPerSecond - 1) / _bytesPerSecond;

    // A new flow can also wake the sender. The sender always rechecks the
    // clock, so stale signals cannot grant extra credit.
    internal void WakeAfter(int bytes) =>
        _wake.Change((int)((bytes * 1000L + _bytesPerSecond - 1) / _bytesPerSecond), Timeout.Infinite);

    public void Dispose() => _wake.Dispose();
}

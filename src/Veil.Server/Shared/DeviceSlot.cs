using System.Diagnostics;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

// One slot per local policy object. A lease owns the only packet reader.
// No transport, credentials, ciphertext or userspace queue survives the lease.
internal sealed class DeviceSlot : IDisposable
{
    private readonly object _gate = new();
    private IPacketDevice? _idle;
    private Timer? _timer;
    private long _since;
    private string? _plan;
    private bool _busy, _closed;

    internal async Task<IPacketDevice> AcquireAsync(string identity, TimeSpan hold,
        Func<CancellationToken, Task<IPacketDevice>> open, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (hold == TimeSpan.Zero) return await open(ct);
        IPacketDevice? device;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            if (_busy) throw new IOException("Network interface is in use");
            if (_plan != identity || Stopwatch.GetElapsedTime(_since) >= hold) Clear();
            _busy = true;
            _timer?.Dispose();
            _timer = null;
            device = _idle;
            _idle = null;
            _plan = identity;
        }
        try
        {
            if (device == null) device = await open(ct);
            else device.DiscardPending();
            ct.ThrowIfCancellationRequested();
            lock (_gate) ObjectDisposedException.ThrowIf(_closed, this);
            return new Lease(this, device, hold);
        }
        catch
        {
            device?.Dispose();
            lock (_gate) _busy = false;
            throw;
        }
    }

    private void Return(IPacketDevice device, TimeSpan hold, bool broken)
    {
        lock (_gate)
        {
            _busy = false;
            if (_closed || broken) { device.Dispose(); return; }
            _idle = device;
            _since = Stopwatch.GetTimestamp();
            // A queued timer from an earlier lease must not expire a later one.
            Timer? expiry = null;
            expiry = new Timer(_ =>
            {
                lock (_gate) if (_timer == expiry) Clear();
            }, null, hold, Timeout.InfiniteTimeSpan);
            _timer = expiry;
        }
    }

    private void Clear()
    {
        _timer?.Dispose();
        _timer = null;
        _idle?.Dispose();
        _idle = null;
    }

    public void Dispose()
    {
        lock (_gate) { _closed = true; Clear(); }
    }

    private sealed class Lease(DeviceSlot owner, IPacketDevice device, TimeSpan hold) : IPacketDevice
    {
        private int _released;
        private volatile bool _broken;
        public int Read(byte[] buffer, CancellationToken ct)
        {
            try { return device.Read(buffer, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { _broken = true; throw; }
        }
        public bool Write(byte[] packet, int length)
        {
            try { return device.Write(packet, length); }
            catch { _broken = true; throw; }
        }
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) owner.Return(device, hold, _broken);
        }
    }
}

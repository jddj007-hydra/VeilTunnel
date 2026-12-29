using System.Buffers.Binary;
using System.Threading.Channels;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

// One TUN reader, one sender. Round-robin between IPv4 flows, FIFO inside a
// flow. Queue slots correspond to the bounded packet pool, never to peer IDs.
internal sealed class PacketQueue
{
    private readonly record struct Flow(ulong Addresses, byte Protocol, uint Ports)
    {
        public static Flow From(ReadOnlySpan<byte> ip)
        {
            // VeilNetPlan.Allows already verified an IPv4 header with IHL=5.
            // Never treat a fragment payload as a pair of transport ports.
            bool pair = ip[9] is 6 or 17 && ip.Length >= 24 &&
                (BinaryPrimitives.ReadUInt16BigEndian(ip[6..]) & 0x3fff) == 0;
            return new(BinaryPrimitives.ReadUInt64BigEndian(ip[12..]), ip[9],
                pair ? BinaryPrimitives.ReadUInt32BigEndian(ip[20..]) : 0);
        }
    }

    private struct Slot
    {
        public (byte[] Packet, int Length) Value;
        public int Next;
    }

    private readonly object _gate = new();
    private readonly Channel<bool> _ready = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1) { SingleReader = true });
    private readonly Slot[] _slots;
    private readonly Dictionary<Flow, (int First, int Last, int Count)> _flows = new();
    private readonly Queue<Flow> _order = new();
    private readonly Queue<Flow>? _arrivals;
    private int _arrivalBytes, _turnBytes;
    private int _free;
    private bool _probe, _yieldFront;
    private readonly bool _fifo;

    public PacketQueue(int capacity, bool paced = false, bool fifo = false)
    {
        _fifo = fifo;
        if (paced) _arrivals = new Queue<Flow>();
        _slots = new Slot[capacity];
        for (int i = 0; i < capacity; i++) _slots[i].Next = i + 1;
    }

    // A wakeup is held until consumed. The sender drains the queue before
    // waiting again, so a stale wakeup can cause at most one empty drain.
    public ValueTask<bool> WaitAsync(CancellationToken stop) => _ready.Reader.ReadAsync(stop);
    internal void Wake() => _ready.Writer.TryWrite(true);

    public void TryProbe()
    {
        lock (_gate)
        {
            if (_flows.Count != 0 || _probe) return;
            _probe = true;
            _ready.Writer.TryWrite(true);
        }
    }

    public void Write(byte[] packet, int length)
    {
        var flow = _fifo ? default : Flow.From(packet.AsSpan(0, length));
        lock (_gate)
        {
            if (_free == _slots.Length) throw new InvalidOperationException("IP queue accounting");
            int slot = _free;
            _free = _slots[slot].Next;
            _slots[slot].Value = (packet, length);
            if (_flows.TryGetValue(flow, out var list))
            {
                _slots[list.Last].Next = slot;
                _flows[flow] = (list.First, slot, list.Count + 1);
            }
            else
            {
                _flows.Add(flow, (slot, slot, 1));
                (_arrivals ?? _order).Enqueue(flow);
                if (_flows.Count == 1 || _arrivals != null) Wake();
            }
        }
    }

    // Only on overflow, and only for a flow without a queued packet.
    // A few bulk flows may fill the queue together. Drop the oldest unsent
    // packet of the deepest backlog. Stop admitting new flows this way once
    // there are already more than half as many flows as configured slots.
    public byte[]? MakeRoom(ReadOnlySpan<byte> ip)
    {
        if (_fifo) return null;
        var flow = Flow.From(ip);
        lock (_gate)
        {
            if (_flows.Count > _slots.Length / 2 || _flows.ContainsKey(flow)) return null;
            Flow longest = default;
            (int First, int Last, int Count) list = default;
            foreach (var (key, pending) in _flows)
            {
                if (pending.Count <= list.Count) continue;
                longest = key;
                list = pending;
                if (list.Count > _slots.Length / 2) break;
            }
            if (list.Count < 2) return null;
            ref var slot = ref _slots[list.First];
            var buffer = slot.Value.Packet;
            _flows[longest] = (slot.Next, list.Last, list.Count - 1);
            // The sender may have reserved another short packet in this
            // turn. Its replacement at the front may be full-sized.
            if (_turnBytes > 0 && _order.Peek() == longest)
            {
                _turnBytes = 0;
                _order.Enqueue(_order.Dequeue());
            }
            Release(list.First);
            return buffer;
        }
    }

    private void Release(int index)
    {
        _slots[index].Value = default;
        _slots[index].Next = _free;
        _free = index;
    }

    public bool TryRead(out (byte[] Packet, int Length) next, bool allowProbe = true) =>
        TryRead(out next, int.MaxValue, out _, allowProbe);

    public bool TryRead(out (byte[] Packet, int Length) next, int available,
        out int missing, bool allowProbe = true)
    {
        lock (_gate)
        {
            missing = 0;
            next = default;
            if (_probe)
            {
                if (!allowProbe) return false;
                _probe = false;
                next = (Array.Empty<byte>(), 0);
                return true;
            }
            // When paced, spend spare credit on new flows before waiting
            // for a bulk packet. After one KiB, give a backlogged flow a
            // turn even if more new flows join. No port or protocol bias.
            var ready = _arrivals is { Count: > 0 } && (_order.Count == 0 || _arrivalBytes < 1024)
                ? _arrivals : _order;
            if (_yieldFront && _order.Count > 1)
            {
                _order.Enqueue(_order.Dequeue());
                _yieldFront = false;
            }
            if (!ready.TryPeek(out var flow)) return false;
            var list = _flows[flow];
            ref var slot = ref _slots[list.First];
            if (slot.Value.Length > available)
            {
                missing = slot.Value.Length - available;
                return false;
            }
            // One full packet per turn is enough for a bulk flow. On an
            // asymmetric link, short packets such as TCP acknowledgements
            // must not be limited to one per full-sized packet in reverse.
            // Only paced backlogs can share a turn. New flows can still
            // preempt it, and no turn waits to fill its allowance.
            bool keepFront = false;
            if (_arrivals != null && ready == _order)
            {
                int sent = _turnBytes + slot.Value.Length;
                keepFront = list.Count > 1 && sent + _slots[slot.Next].Value.Length <= 512;
                _turnBytes = keepFront ? sent : 0;
            }
            if (!keepFront) ready.Dequeue();
            _arrivalBytes = ready == _arrivals && _order.Count > 0 ? _arrivalBytes + slot.Value.Length : 0;
            _yieldFront = _arrivals == null && list.Count > 1 && _order.Count == 0;
            next = slot.Value;
            if (list.First == list.Last)
                _flows.Remove(flow);
            else
            {
                _flows[flow] = (slot.Next, list.Last, list.Count - 1);
                if (!keepFront) _order.Enqueue(flow);
            }
            Release(list.First);
            return true;
        }
    }
}

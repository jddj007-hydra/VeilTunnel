using System.Security.Cryptography;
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

// Only the authenticated QUIC DATAGRAM helper implements this interface.
// A stream always uses individual Veil frames and the ordered E2E counter.
internal interface IQuicPacketLink : IFrameLink
{
    int AppendPacket(ReadOnlySpan<byte> packet);
    ValueTask SendPacketsAsync(CancellationToken ct);
}

// Shared packet loop for a direct server and both ends of a site tunnel.
internal static class DirectPacketPump
{
    internal static async Task RunAsync(IPacketDevice device, VeilNetPlan plan, IFrameLink data,
        VeilCrypto crypto, CancellationToken ct, Action<string> report, int burstWaitMs = 0,
        TimeSpan relayKeepAlive = default, Func<CancellationTokenSource, Task>? watch = null)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stop = lifetime.Token;
        var pipe = data as IQuicPacketLink;
        bool datagrams = pipe != null;
        if (data is StreamLink input) input.EnableReadAhead();
        using var interrupt = datagrams ? stop.Register(data.Abort) : default;
        var stats = new PacketStats();
        int capacity = plan.SendQueueCapacity;
        bool keepAlive = relayKeepAlive > TimeSpan.Zero;
        var outbound = new PacketQueue(capacity, plan.SendRateKbps != 0, fifo: !datagrams && plan.SendRateKbps == 0);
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
                if (next == null)
                {
                    next = outbound.MakeRoom(buffer.AsSpan(0, n));
                    if (next == null) continue;
                    Interlocked.Increment(ref stats.FlowReplaced);
                }
                outbound.Write(buffer, n);
                buffer = next;
            }
        }

        async Task Send()
        {
            using var pacer = plan.SendRateKbps == 0 ? null : new PacketPacer(plan.SendRateKbps, outbound);
            int maxLength = datagrams ? plan.Mtu : plan.Mtu + VeilCrypto.MaxFrameOverhead;
            var batch = data is StreamLink stream ? new StreamLink.MessageBatch(stream) : null;
            byte[] encrypted = datagrams || batch != null ? [] : new byte[maxLength];
            // A reader resuming after a stall needs a returned buffer even
            // if the last write is still completing on the sender.
            var sending = new (byte[] Packet, int Length)[pacer == null && !datagrams ? 2 : Math.Min(8, capacity / 2)];
            while (!stop.IsCancellationRequested)
            {
                int budget = pacer?.Budget() ?? int.MaxValue;
                int available = budget > 0 ? int.MaxValue : plan.Mtu + budget;
                if (!outbound.TryRead(out var queued, available, out int missing))
                {
                    if (missing > 0) pacer!.WakeAfter(missing);
                    await outbound.WaitAsync(stop);
                    continue;
                }
                var (packet, length) = queued;
                if (length == 0)
                {
                    // Force QUIC to check reachability without advancing the E2E
                    // stream counter. The negotiated relay consumes this frame.
                    await data.SendAsync(ReadOnlyMemory<byte>.Empty, true, stop);
                    continue;
                }
                if (batch != null || pipe != null)
                {
                    // Combine only packets already waiting. Each gets its own
                    // authenticated frame or datagram. No batching timer.
                    int count = 0, total = 0, space;
                    var current = (Packet: packet, Length: length);
                    do
                    {
                        if (batch != null)
                        {
                            batch.Commit(crypto.SealInto(current.Packet.AsSpan(0, current.Length), batch.Payload));
                            space = batch.Available;
                        }
                        else space = pipe!.AppendPacket(current.Packet.AsSpan(0, current.Length));
                        total += current.Length;
                        sending[count++] = current;
                    } while (total < budget && count < sending.Length && space >= maxLength &&
                        outbound.TryRead(out current, allowProbe: false));
                    pacer?.Charge(total);
                    await (batch != null ? batch.SendAsync(stop) : pipe!.SendPacketsAsync(stop));
                    for (int i = 0; i < count; i++)
                    {
                        stats.Sent(sending[i].Length);
                        buffers.Return(sending[i].Packet);
                    }
                    continue;
                }
                pacer?.Charge(length);
                int sealedSize = crypto.SealInto(packet.AsSpan(0, length), encrypted);
                await data.SendAsync(encrypted.AsMemory(0, sealedSize), true, stop);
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
                if (sent == previous) outbound.TryProbe();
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
        if (watch != null) tasks.Add(watch(lifetime));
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

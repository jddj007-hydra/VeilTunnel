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

/// <summary>
/// Stream-only VeilNet IPv4 packet pump (used by Mode C direct tunnels over WSS / H2 / H3).
/// Supports v1 and v2 padded sealed frames with strict RFC 1918 bidirectional filtering.
/// </summary>
internal static class DirectPacketPump
{
    internal static async Task RunAsync(
        IPacketDevice device,
        VeilNetPlan plan,
        IFrameLink data,
        VeilCrypto crypto,
        CancellationToken ct,
        Action<string> report)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stop = lifetime.Token;
        long txPackets = 0, rxPackets = 0, txBytes = 0, rxBytes = 0;
        long dropOutbound = 0, dropInbound = 0, queueFull = 0, deviceBusy = 0;

        string FormatStats() =>
            $"txPackets={Interlocked.Read(ref txPackets)} txBytes={Interlocked.Read(ref txBytes)} " +
            $"rxPackets={Interlocked.Read(ref rxPackets)} rxBytes={Interlocked.Read(ref rxBytes)} " +
            $"dropOutbound={Interlocked.Read(ref dropOutbound)} dropInbound={Interlocked.Read(ref dropInbound)} " +
            $"queueFull={Interlocked.Read(ref queueFull)} deviceBusy={Interlocked.Read(ref deviceBusy)}";

        int capacity = plan.SendQueueCapacity;
        var outbound = Channel.CreateBounded<(byte[] Packet, int Length)>(
            new BoundedChannelOptions(capacity) { SingleReader = true, SingleWriter = true });
        var available = Channel.CreateBounded<byte[]>(capacity);
        var buffers = new List<byte[]>(capacity + 1);

        byte[] Allocate()
        {
            var packet = new byte[plan.Mtu + 1];
            buffers.Add(packet);
            return packet;
        }

        void ReadDevice()
        {
            var buffer = Allocate();
            while (!stop.IsCancellationRequested)
            {
                int n = device.Read(buffer, stop);
                if (!plan.Allows(buffer.AsSpan(0, n), inbound: false))
                {
                    Interlocked.Increment(ref dropOutbound);
                    continue;
                }
                if (!available.Reader.TryRead(out var next))
                {
                    if (buffers.Count == capacity + 1)
                    {
                        Interlocked.Increment(ref queueFull);
                        continue;
                    }
                    next = Allocate();
                }
                if (!outbound.Writer.TryWrite((buffer, n)))
                    throw new InvalidOperationException("IP queue accounting");
                buffer = next;
            }
        }

        async Task Send()
        {
            var encrypted = new byte[plan.Mtu + VeilCrypto.MaxFrameOverhead];
            await foreach (var (packet, length) in outbound.Reader.ReadAllAsync(stop).ConfigureAwait(false))
            {
                int sealedSize = crypto.SealInto(packet.AsSpan(0, length), encrypted);
                await data.SendAsync(encrypted.AsMemory(0, sealedSize), endOfMessage: true, stop)
                    .ConfigureAwait(false);
                Interlocked.Increment(ref txPackets);
                Interlocked.Add(ref txBytes, length);
                if (!available.Writer.TryWrite(packet))
                    throw new InvalidOperationException("IP buffer accounting");
            }
        }

        async Task Receive()
        {
            var encrypted = new byte[plan.Mtu + VeilCrypto.MaxFrameOverhead];
            var packet = new byte[plan.Mtu];
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var frame = await FrameIo.ReceiveFullMessageAsync(data, encrypted, stop).ConfigureAwait(false);
                    if (frame.Closed) return;
                    var size = crypto.Open(encrypted.AsSpan(0, frame.Count), packet);
                    if (!plan.Allows(packet.AsSpan(0, size), inbound: true))
                        Interlocked.Increment(ref dropInbound);
                    else if (!device.Write(packet, size))
                        Interlocked.Increment(ref deviceBusy);
                    else
                    {
                        Interlocked.Increment(ref rxPackets);
                        Interlocked.Add(ref rxBytes, size);
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(packet);
            }
        }

        async Task Report()
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
            while (await timer.WaitForNextTickAsync(stop).ConfigureAwait(false))
                report($"VeilNet stats {FormatStats()}");
        }

        var tasks = new List<Task>
        {
            Task.Factory.StartNew(ReadDevice, stop, TaskCreationOptions.LongRunning, TaskScheduler.Default),
            Send(),
            Receive(),
            Report()
        };

        await Task.WhenAny(tasks).ConfigureAwait(false);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            foreach (var b in buffers)
                CryptographicOperations.ZeroMemory(b);
            report($"VeilNet final {FormatStats()} readBuffers={buffers.Count}");
        }
    }
}

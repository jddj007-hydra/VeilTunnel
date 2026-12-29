using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class PacketPumpTests
{
    [Fact]
    public async Task DatagramPipeBatchesKeepIndependentLengthPrefixes()
    {
        using var pipe = new MemoryStream();
        using var writer = new QuicDatagramLink.DatagramBatch(pipe);
        var packets = new[] { new byte[20], new byte[1150], new byte[1150], new byte[1120] };
        for (int i = 0; i < packets.Length; i++)
        {
            packets[i].AsSpan().Fill((byte)i);
            writer.Append(packets[i]);
        }
        Assert.Throws<IOException>(() => writer.Append(new byte[1150]));
        Assert.Equal(0, pipe.Length);
        await writer.SendAsync(default);
        Assert.Throws<IOException>(() => writer.Append(new byte[19]));
        Assert.Throws<IOException>(() => writer.Append(new byte[1151]));
        writer.Append(packets[0]);
        await writer.SendAsync(default);
        pipe.Position = 0;
        var prefix = new byte[2];
        foreach (var p in packets.Append(packets[0]))
        {
            pipe.ReadExactly(prefix);
            var actual = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
            pipe.ReadExactly(actual);
            Assert.Equal(p, actual);
        }
        Assert.Equal(pipe.Length, pipe.Position);
    }

    private sealed class Device(bool idle) : IPacketDevice
    {
        private int _reads, _writes;
        public ManualResetEventSlim Ready { get; } = new(!idle);
        public TaskCompletionSource Delivered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Read(byte[] packet, CancellationToken ct)
        {
            Ready.Wait(ct);
            if (++_reads > 2)
            {
                ct.WaitHandle.WaitOne();
                ct.ThrowIfCancellationRequested();
            }
            Convert.FromHexString("450000140000000040010000c0a80102c0a80203").CopyTo(packet, 0);
            if (_reads == 1) packet[0] = 0;
            return 20;
        }

        public bool Write(byte[] packet, int length)
        {
            if (++_writes == 1) return false;
            Delivered.TrySetResult();
            return true;
        }

        public void Dispose() => Ready.Dispose();
    }

    private static PacketBufferPool FullPool(PacketStats stats, int burstWaitMs, out byte[][] held)
    {
        var options = VeilNetTests.Config();
        options.SendQueueCapacity = 8;
        var pool = new PacketBufferPool(new VeilNetPlan(options), stats, burstWaitMs);
        held = Enumerable.Range(0, options.SendQueueCapacity + 1)
            .Select(_ => Assert.IsType<byte[]>(pool.Rent(default))).ToArray();
        Assert.Equal(9, held.Distinct().Count());
        return pool;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FullQueueWakesOnBufferReturnOrSessionCancellation(bool cancel)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        var stats = new PacketStats();
        // Use a long budget so the test synchronizes on the wait instead of racing a timer.
        using var pool = FullPool(stats, 30_000, out var held);
        var next = Task.Run(() => pool.Rent(stop.Token));
        while (Interlocked.Read(ref stats.QueueWaits) == 0)
            await Task.Delay(1, timeout.Token);

        if (cancel)
        {
            stop.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => next.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.Equal(0, stats.QueueResumed);
        }
        else
        {
            pool.Return(held[0]);
            Assert.Same(held[0], await next.WaitAsync(timeout.Token));
            Assert.Equal(1, stats.QueueResumed);
        }
        Assert.Equal(0, stats.QueueFull);
        Assert.Equal(9, pool.Count);
    }

    [Fact]
    public void SustainedCongestionSpendsOneBudgetUntilTheQueueDrains()
    {
        var stats = new PacketStats();
        using var pool = FullPool(stats, 5, out var held);
        for (int i = 0; i < 100; i++) Assert.Null(pool.Rent(default));
        pool.Return(held[0]);
        Assert.Same(held[0], pool.Rent(default));
        Assert.Null(pool.Rent(default)); // one returned packet cannot reset the budget
        Assert.Equal(1, stats.QueueWaits);
        Assert.Equal(101, stats.QueueFull);

        foreach (var packet in held.Take(8)) pool.Return(packet);
        for (int i = 0; i < 8; i++) Assert.Same(held[i], pool.Rent(default));
        Assert.Null(pool.Rent(default));
        Assert.Equal(2, stats.QueueWaits);
        Assert.Equal(0, stats.QueueResumed);
        Assert.Equal(102, stats.QueueFull);
        Assert.Equal(9, pool.Count);
    }

    [Fact]
    public void ZeroBudgetDropsImmediatelyAndDisposalWipesAllBuffers()
    {
        var stats = new PacketStats();
        var pool = FullPool(stats, 0, out var held);
        using (pool)
        {
            foreach (var b in held) b.AsSpan().Fill(0xA5);
            Assert.Null(pool.Rent(default));
            Assert.Equal(1, stats.QueueFull);
            Assert.Equal(0, stats.QueueWaits);
            pool.Return(held[0]);
        }
        foreach (var b in held) Assert.False(b.AsSpan().ContainsAnyExcept((byte)0));
    }

    private sealed class BurstDevice(bool multipleFlows) : IPacketDevice
    {
        private int _reads;
        public TaskCompletionSource BurstSent { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resumed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ManualResetEventSlim Resume { get; } = new(false);

        public int Read(byte[] packet, CancellationToken ct)
        {
            if (++_reads == 17)
            {
                BurstSent.TrySetResult();
                Resume.Wait(ct);
            }
            if (_reads > 17)
            {
                Resumed.TrySetResult();
                ct.WaitHandle.WaitOne();
                ct.ThrowIfCancellationRequested();
            }
            Convert.FromHexString("450000140000000040010000c0a80102c0a80203").CopyTo(packet, 0);
            packet[5] = (byte)_reads; // IPv4 identification
            // Try one second flow before the queue fills, another during overflow.
            if (multipleFlows && _reads is 6 or 16) packet[15] = (byte)(_reads + 3);
            return 20;
        }

        public bool Write(byte[] packet, int length) => throw new InvalidOperationException();
        public void Dispose() => Resume.Dispose();
    }

    private sealed class PausableStream(Socket socket) : NetworkStream(socket, ownsSocket: false)
    {
        private int _sent;
        public Task Ready { get; set; } = Task.CompletedTask;
        public Task? AfterEight { get; set; }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            await Ready.WaitAsync(ct);
            await base.WriteAsync(buffer, ct);
            if (AfterEight == null) return;
            // The peer can see the entire burst before our final write
            // completes. Hold that write until the next packet was queued.
            while (buffer.Length > 0)
            {
                int size = BinaryPrimitives.ReadInt32BigEndian(buffer.Span);
                buffer = buffer[(4 + size)..];
                _sent++;
            }
            if (_sent == 8) await AfterEight.WaitAsync(ct);
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task StalledRelayDropsOnlyOverflowAndPreservesOrderAfterRecovery(bool optIn, bool multipleFlows)
    {
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timer.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var tcp = new TcpClient();
        await tcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        using var stream = new PausableStream(tcp.Client);
        await using var client = new StreamLink(stream);
        await using var server = new StreamLink(peer.GetStream());
        var keys = await HandshakeAsync(client, server, ct);
        using var tx = keys.Tx;
        using var rx = keys.Rx;
        using var device = new BurstDevice(multipleFlows);
        await using var path = new QuicPath();
        var options = VeilNetTests.Config();
        options.SendQueueCapacity = 8;
        if (optIn) options.EnableRelayBurstWait = true;
        string summary = "";
        // Keep the first send pending until the reader has handled all 16 packets.
        stream.Ready = device.BurstSent.Task;
        stream.AfterEight = device.Resumed.Task;
        var run = PacketPump.RunAsync(device, new VeilNetPlan(options), client, path, tx, ct,
            s => summary = s, PacketPump.RelayProbeInterval);
        var frame = new byte[256];
        var plain = new byte[100];
        try
        {
            foreach (int id in Enumerable.Range(1, 8).Append(17))
            {
                if (id == 17) device.Resume.Set();
                int n = await FrameIo.ReceiveBinaryMessageAsync(server, frame, ct);
                Assert.Equal(20, rx.Open(frame.AsSpan(0, n), plain));
                Assert.Equal(id, plain[5]);
            }
        }
        finally
        {
            timer.Cancel();
            await run.WaitAsync(TimeSpan.FromSeconds(3));
        }
        Assert.Contains("txPackets=9 ", summary);
        Assert.Contains("queueFull=8 ", summary);
        Assert.Contains("flowReplaced=0 ", summary);
        Assert.Contains($"queueWaits={(optIn ? 1 : 0)} queueResumed=0 readBuffers=9", summary);
    }

    private static async Task<(VeilCrypto Tx, VeilCrypto Rx)> HandshakeAsync(
        StreamLink client, StreamLink server, CancellationToken ct)
    {
        var accept = VeilCrypto.ServerHandshakeAsync(
            (b, t) => FrameIo.ReceiveBinaryMessageAsync(server, b, t),
            (b, t) => server.SendAsync(b, true, t).AsTask(), "test", null, ct);
        var tx = await VeilCrypto.ClientHandshakeAsync(
            (b, t) => FrameIo.ReceiveBinaryMessageAsync(client, b, t),
            (b, t) => client.SendAsync(b, true, t).AsTask(), "test", null, ct);
        return (tx, await accept);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RelayCountsPacketsAndDropsAndStopsTheDeviceReader(bool keepAlive)
    {
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timer.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var tcp = new TcpClient();
        await tcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        await using var client = new StreamLink(tcp.GetStream());
        await using var server = new StreamLink(peer.GetStream());
        var keys = await HandshakeAsync(client, server, ct);
        using var tx = keys.Tx;
        using var rx = keys.Rx;
        using var device = new Device(idle: keepAlive);
        await using var path = new QuicPath();
        var plan = new VeilNetPlan(VeilNetTests.Config());
        string summary = "";
        var run = PacketPump.RunAsync(device, plan, client, path, tx, ct, s => summary = s,
            keepAlive ? TimeSpan.FromMilliseconds(50) : default);
        var frame = new byte[256];
        if (keepAlive)
        {
            // No TUN packet has been released yet. An empty transport frame
            // must not consume a crypto counter or a packet-buffer slot.
            Assert.Equal(0, await FrameIo.ReceiveBinaryMessageAsync(server, frame, ct));
            device.Ready.Set();
        }
        int n;
        do { n = await FrameIo.ReceiveBinaryMessageAsync(server, frame, ct); }
        while (keepAlive && n == 0);
        var plain = new byte[100];
        Assert.Equal(20, rx.Open(frame.AsSpan(0, n), plain));
        Assert.True(plan.Allows(plain.AsSpan(0, 20), false));
        await server.SendAsync(rx.Seal(plain.AsSpan(0, 20)), true, ct); // wrong direction
        plain[14] = 2;
        plain[18] = 1;
        for (int i = 0; i < 2; i++)
            await server.SendAsync(rx.Seal(plain.AsSpan(0, 20)), true, ct);
        await device.Delivered.Task.WaitAsync(ct);
        timer.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Contains("txPackets=1 txBytes=20 rxPackets=1 rxBytes=20", summary);
        Assert.Contains("readBuffers=2", summary);
        Assert.Contains("dropOutbound=1 dropInbound=1 queueFull=0 deviceBusy=1", summary);
        Assert.Contains("queueWaits=0 queueResumed=0", summary);
    }
}

using System.Buffers.Binary;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class PacketQueueTests
{
    private static byte[] Packet(ushort port, ushort id, byte protocol = 6, ushort flags = 0)
    {
        byte[] p = new byte[1120];
        p[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(6), flags);
        p[8] = 64;
        p[9] = protocol;
        p[12] = 10;
        p[15] = 1;
        p[16] = 10;
        p[19] = 2;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(20), port);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(22), 443);
        return p;
    }

    private static void Send(PacketQueue queue, byte[] packet) => queue.Write(packet, packet.Length);

    private static (ushort Port, ushort Id) Read(PacketQueue queue)
    {
        Assert.True(queue.TryRead(out var value));
        Assert.Equal(value.Packet.Length, value.Length);
        return (BinaryPrimitives.ReadUInt16BigEndian(value.Packet.AsSpan(20)),
            BinaryPrimitives.ReadUInt16BigEndian(value.Packet.AsSpan(4)));
    }

    private static byte[] ShortPacket(ushort port, ushort id)
    {
        var packet = Packet(port, id)[..64];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 64);
        return packet;
    }

    [Fact]
    public void OverflowEndsAShortTurnBeforeReplacingItsNextPacket()
    {
        var queue = new PacketQueue(8, paced: true);
        var shortFront = ShortPacket(1, 3);
        Send(queue, ShortPacket(1, 1));
        Send(queue, ShortPacket(1, 2));
        Send(queue, shortFront);
        for (ushort i = 4; i <= 6; i++) Send(queue, Packet(1, i));
        Send(queue, Packet(2, 1));
        Send(queue, Packet(2, 2));
        Assert.Equal((1, 1), Read(queue));
        Assert.Equal((2, 1), Read(queue));
        Assert.Equal((1, 2), Read(queue)); // the next short packet fits in this turn
        for (ushort i = 7; i <= 9; i++) Send(queue, Packet(1, i));

        var arrival = ShortPacket(3, 1);
        Assert.Same(shortFront, queue.MakeRoom(arrival));
        // The sender may run before the device reader enqueues the arrival.
        // Flow 1 now has a full-sized packet at its head and should yield.
        Assert.Equal((2, 2), Read(queue));
        Send(queue, arrival);
        Assert.Equal((3, 1), Read(queue));
        for (int i = 4; i <= 9; i++) Assert.Equal((1, i), Read(queue));
        Assert.False(queue.TryRead(out _));
    }

    [Fact]
    public void PacedSmallPacketsShareOneBoundedTurn()
    {
        var queue = new PacketQueue(16, paced: true);
        for (ushort i = 1; i <= 10; i++) Send(queue, ShortPacket(1, i));
        Send(queue, Packet(2, 1));
        Send(queue, Packet(2, 2));

        // One first packet from each flow. Backlogged small packets may
        // then send up to 512 bytes before the bulk stream gets its turn.
        Assert.Equal((1, 1), Read(queue));
        Assert.Equal((2, 1), Read(queue));
        Assert.Equal((1, 2), Read(queue));
        Send(queue, ShortPacket(3, 1));
        Assert.Equal((3, 1), Read(queue));
        for (int i = 3; i <= 9; i++) Assert.Equal((1, i), Read(queue));
        Assert.Equal((2, 2), Read(queue));
        Assert.Equal((1, 10), Read(queue));
        Assert.False(queue.TryRead(out _));
    }

    [Fact]
    public void AFullSizedPacketNeedsItsOwnTurnAfterASmallPacket()
    {
        var queue = new PacketQueue(8, paced: true);
        Send(queue, ShortPacket(1, 1));
        Send(queue, ShortPacket(1, 2));
        Send(queue, Packet(1, 3));
        Send(queue, Packet(2, 1));
        Send(queue, Packet(2, 2));
        Assert.Equal((1, 1), Read(queue));
        Assert.Equal((2, 1), Read(queue));
        Assert.False(queue.TryRead(out _, 63, out int missing));
        Assert.Equal(1, missing);
        Assert.Equal((1, 2), Read(queue));
        Assert.Equal((2, 2), Read(queue));
        Assert.Equal((1, 3), Read(queue));
    }

    [Fact]
    public void AnotherFlowDoesNotWaitBehindAnEntireBulkTransfer()
    {
        var queue = new PacketQueue(128);
        for (ushort i = 1; i <= 127; i++) Send(queue, Packet(1234, i));
        Send(queue, Packet(1235, 1));
        Assert.Equal((1234, 1), Read(queue));
        Assert.Equal((1235, 1), Read(queue));
        for (ushort i = 2; i <= 127; i++) Assert.Equal((1234, (int)i), Read(queue));
        Assert.False(queue.TryRead(out _));
    }

    [Fact]
    public void SmallArrivalsCanSpendPartialCreditButCannotStarveBulk()
    {
        var queue = new PacketQueue(8, paced: true);
        Send(queue, Packet(1, 1));
        Send(queue, Packet(1, 2));
        Assert.Equal((1, 1), Read(queue));
        for (ushort i = 0; i < 16; i++)
        {
            var small = Packet((ushort)(2 + i), 1)[..64];
            BinaryPrimitives.WriteUInt16BigEndian(small.AsSpan(2), 64);
            Send(queue, small);
            Assert.True(queue.TryRead(out var sent, 80, out _));
            Assert.Same(small, sent.Packet);
        }
        Send(queue, Packet(99, 1));
        Assert.Equal((1, 2), Read(queue));
        Assert.Equal((99, 1), Read(queue));
    }

    [Fact]
    public async Task ABlockedLargePacketDoesNotDelayAnEligibleNewFlow()
    {
        var queue = new PacketQueue(8, paced: true);
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        Send(queue, Packet(1, 1));
        Send(queue, Packet(1, 2));
        Assert.True(await queue.WaitAsync(timer.Token));
        Assert.Equal((1, 1), Read(queue));
        Assert.False(queue.TryRead(out _, 100, out int missing));
        Assert.Equal(1020, missing);
        var waiting = queue.WaitAsync(timer.Token);
        Assert.False(waiting.IsCompleted);
        var request = Packet(2, 3)[..80];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), 80);
        Send(queue, request);
        Assert.True(await waiting);
        Assert.True(queue.TryRead(out var selected, 100, out missing));
        Assert.Equal(0, missing);
        Assert.Same(request, selected.Packet);
        Assert.Equal((1, 2), Read(queue));
    }

    [Fact]
    public void NewArrivalTakesTheNextTurnWhileTheOnlyFlowIsWriting()
    {
        var queue = new PacketQueue(8);
        Send(queue, Packet(1, 1));
        Send(queue, Packet(1, 2));
        Assert.Equal((1, 1), Read(queue));
        Send(queue, Packet(2, 3));
        Assert.Equal((2, 3), Read(queue));
        Send(queue, Packet(3, 4));
        Assert.Equal((1, 2), Read(queue));
        Assert.Equal((3, 4), Read(queue));
    }

    [Fact]
    public void OverflowOnlyDisplacesBacklogAndStopsAtTheFlowLimit()
    {
        var queue = new PacketQueue(8);
        var batch = Enumerable.Range(0, 8).Select(i => Packet(1, (ushort)i)).ToArray();
        foreach (var item in batch) Send(queue, item);
        Assert.Null(queue.MakeRoom(Packet(1, 8)));
        for (ushort i = 0; i < 4; i++)
        {
            var next = Packet((ushort)(i + 2), i);
            Assert.Same(batch[i], queue.MakeRoom(next));
            Send(queue, next);
            Assert.Null(queue.MakeRoom(next));
        }
        Assert.Null(queue.MakeRoom(Packet(9, 1)));
        Assert.Equal((1, 4), Read(queue));
        for (int i = 0; i < 4; i++) Assert.Equal((i + 2, i), Read(queue));
        for (int i = 5; i < 8; i++) Assert.Equal((1, i), Read(queue));
        Assert.False(queue.TryRead(out _));
    }

    [Fact]
    public void SeveralBulkFlowsCanMakeRoomForAnUnrepresentedFlow()
    {
        var queue = new PacketQueue(8, paced: true);
        for (ushort i = 0; i < 3; i++) Send(queue, Packet(1, i));
        for (ushort i = 0; i < 4; i++) Send(queue, Packet(2, i));
        Send(queue, Packet(3, 0));
        Assert.Null(queue.MakeRoom(Packet(3, 1)));
        var arrival = Packet(4, 0);
        Assert.Equal(Packet(2, 0), queue.MakeRoom(arrival));
        Send(queue, arrival);
        Assert.Equal((1, 0), Read(queue));
        Assert.Equal((2, 1), Read(queue));
        // Each 1120-byte arrival uses the full priority credit. A bulk
        // flow gets one turn before the next arrival can go through.
        Assert.Equal((1, 1), Read(queue));
        Assert.Equal((3, 0), Read(queue));
        Assert.Equal((2, 2), Read(queue));
        Assert.Equal((4, 0), Read(queue));
        Assert.Equal((1, 2), Read(queue));
        Assert.Equal((2, 3), Read(queue));
        Assert.False(queue.TryRead(out _));
    }

    [Fact]
    public void EqualPortsOnDifferentHostsAndProtocolsAreIndependent()
    {
        var queue = new PacketQueue(8);
        Send(queue, Packet(123, 1));
        Send(queue, Packet(123, 2));
        var other = Packet(123, 3);
        other[15] = 3;
        Send(queue, other);
        Send(queue, Packet(123, 4, protocol: 17));
        foreach (int id in new[] { 1, 3, 4, 2 }) Assert.Equal((123, id), Read(queue));
    }

    [Fact]
    public void AllFlowsMakeProgressWithContinualRefills()
    {
        var queue = new PacketQueue(8);
        for (ushort i = 0; i < 8; i++) Send(queue, Packet(i, 0));
        for (ushort turn = 0; turn < 512; turn++)
        {
            for (ushort i = 0; i < 8; i++)
            {
                Assert.Equal((i, turn), Read(queue));
                Send(queue, Packet(i, (ushort)(turn + 1)));
            }
        }
    }

    [Fact]
    public void FragmentPayloadIsNotAFlowKey()
    {
        var queue = new PacketQueue(8);
        Send(queue, Packet(111, 1, flags: 0x2000));
        Send(queue, Packet(222, 2, flags: 0x2001));
        Send(queue, Packet(333, 3, flags: 2));
        Send(queue, Packet(444, 4));
        Assert.Equal((111, 1), Read(queue));
        Assert.Equal((444, 4), Read(queue));
        Assert.Equal((222, 2), Read(queue));
        Assert.Equal((333, 3), Read(queue));
    }

    [Fact]
    public async Task EmptyReaderWakesForOneProbeAndCancels()
    {
        var queue = new PacketQueue(8);
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var waiting = queue.WaitAsync(timer.Token);
        Assert.False(waiting.IsCompleted);
        queue.TryProbe();
        queue.TryProbe();
        Assert.True(await waiting);
        Send(queue, Packet(1234, 1));
        Assert.False(queue.TryRead(out _, allowProbe: false));
        Assert.True(queue.TryRead(out var saved));
        Assert.Empty(saved.Packet);
        queue.TryProbe();
        Assert.Equal((1234, 1), Read(queue));
        Assert.False(queue.TryRead(out _));
        timer.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => queue.WaitAsync(timer.Token).AsTask());
    }
}

using Veil.Client.Core;
using Veil.Server.Relay;
using Xunit;

namespace Veil.Tests;

public class StreamLinkTests
{
    private sealed class ChunkedStream(byte[] bytes, int limit) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) =>
            base.ReadAsync(buffer[..Math.Min(limit, buffer.Length)], ct);
    }

    private sealed class CountWrites : MemoryStream
    {
        public int Writes, Flushes;

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            Writes++;
            return base.WriteAsync(buffer, ct);
        }

        public override Task FlushAsync(CancellationToken ct)
        {
            Flushes++;
            return base.FlushAsync(ct);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(11)]
    [InlineData(16384)]
    public async Task ReadAheadPreservesSplitHeadersPayloadsAndFragments(int chunk)
    {
        const string wire = "00000002aabb80000002ccdd00000001ee0000000000000001ff";
        await using var link = new StreamLink(new ChunkedStream(Convert.FromHexString(wire), chunk));
        link.EnableReadAhead();
        byte[] b = new byte[1];
        foreach (var (value, end) in new[] { (0xaa, false), (0xbb, true),
            (0xcc, false), (0xdd, false), (0xee, true), (0xff, true) })
        {
            if (value == 0xff) Assert.Equal(new FramePart(0, true), await link.ReceiveAsync(b, default));
            Assert.Equal(new FramePart(1, end), await link.ReceiveAsync(b, default));
            Assert.Equal(value, b[0]);
        }
        Assert.True((await link.ReceiveAsync(b, default)).Closed);
    }

    [Fact]
    public async Task BufferedMessagesRespectLimitsAndCancellation()
    {
        const string wire = "00000001aa00000002bbcc7fffffff";
        await using var link = new StreamLink(new MemoryStream(Convert.FromHexString(wire)));
        link.EnableReadAhead();
        var b = new byte[16];
        Assert.Equal(1, (await link.ReceiveAsync(b, default)).Count);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            link.ReceiveAsync(b, new CancellationToken(true)).AsTask());
        Assert.Equal(new FramePart(2, true), await link.ReceiveAsync(b, default));
        Assert.Equal(new byte[] { 0xbb, 0xcc }, b[..2]);
        await Assert.ThrowsAsync<IOException>(() => link.ReceiveAsync(b, default).AsTask());
    }

    [Fact]
    public async Task BatchedFramesUseOneWriteAndRemainReadableIndividually()
    {
        using var output = new CountWrites();
        await using var link = new StreamLink(output, output, flushOnSend: true);
        var batch = new StreamLink.MessageBatch(link);
        Assert.Throws<IOException>(() => batch.Commit(0));
        Assert.Throws<IOException>(() => batch.Commit(batch.Available + 1));
        foreach (int size in new[] { 1, 84, 1120 })
        {
            batch.Payload[..size].Fill((byte)size);
            batch.Commit(size);
        }
        await batch.SendAsync(default);
        Assert.Equal(1, output.Writes);
        Assert.Equal(1, output.Flushes);
        await link.SendAsync(ReadOnlyMemory<byte>.Empty, true, default);
        batch.Payload[0] = 42;
        batch.Commit(1);
        await batch.SendAsync(default);
        output.Position = 0;
        var buf = new byte[1120];
        foreach (int size in new[] { 1, 84, 1120, 0 })
        {
            Assert.Equal(new FramePart(size, true), await link.ReceiveAsync(buf, default));
            Assert.False(buf.AsSpan(0, size).ContainsAnyExcept((byte)size));
        }
        Assert.Equal(new FramePart(1, true), await link.ReceiveAsync(buf, default));
        Assert.Equal(42, buf[0]);
        Assert.True((await link.ReceiveAsync(buf, default)).Closed);
    }

    [Fact]
    public async Task BatchCannotInterruptAnOpenFragment()
    {
        await using var link = new StreamLink(new MemoryStream());
        await link.SendAsync(new byte[] { 1 }, false, default);
        var batch = new StreamLink.MessageBatch(link);
        Assert.Throws<IOException>(() => batch.Commit(1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RelayOnlyConsumesNegotiatedStandaloneKeepAlives(bool keepAlive)
    {
        const string empty = "00000000";
        const string fragmented = "80000002aabb" + empty; // empty final fragment
        const string packet = "00000001cc";
        const string input = empty + fragmented + empty + packet;
        await using var source = new Veil.Core.StreamLink(new MemoryStream(Convert.FromHexString(input)));
        using var result = new MemoryStream();
        await using var destination = new Veil.Core.StreamLink(result);
        using var session = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int bytes = 0;
        await VeilRelayMiddleware.PumpFramesAsync(source, destination, 4096, session, TimeSpan.Zero,
            n => bytes += n, keepAlive);
        Assert.Equal(Convert.FromHexString(keepAlive ? fragmented + packet : input), result.ToArray());
        Assert.Equal(3, bytes);
    }

    [Fact]
    public async Task SmallBuffersPreserveFragments()
    {
        using var bytes = new MemoryStream();
        await using var link = new StreamLink(bytes);
        await link.SendAsync(new byte[] { 1, 2 }, false, default);
        await link.SendAsync(new byte[] { 3 }, true, default);
        bytes.Position = 0;
        var buf = new byte[1];
        for (int i = 1; i <= 3; i++)
        {
            var part = await link.ReceiveAsync(buf, default);
            Assert.Equal(i, buf[0]);
            Assert.Equal(i == 3, part.EndOfMessage);
        }
        Assert.True((await link.ReceiveAsync(buf, default)).Closed);
    }

    [Theory]
    [InlineData("7fffffff")]
    [InlineData("80000000")]
    [InlineData("000000")]
    [InlineData("00000002ff")]
    public async Task RejectMalformedLength(string hex)
    {
        await using var link = new StreamLink(new MemoryStream(Convert.FromHexString(hex)));
        await Assert.ThrowsAnyAsync<IOException>(() => link.ReceiveAsync(new byte[32], default).AsTask());
    }
}

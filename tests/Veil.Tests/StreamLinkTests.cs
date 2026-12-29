using Veil.Client.Core;
using Veil.Server.Relay;
using Xunit;

namespace Veil.Tests;

public class StreamLinkTests
{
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

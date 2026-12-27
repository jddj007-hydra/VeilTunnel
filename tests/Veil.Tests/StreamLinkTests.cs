using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class StreamLinkTests
{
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

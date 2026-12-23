using Veil.Client;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class RelayPoolTests
{
    [Fact]
    public async Task PreferReachableFastPathsAndAvoidRecentlyBrokenSessions()
    {
        var a = new Uri("tls://one.example:8445");
        var b = new Uri("tls://two.example:8445");
        var pool = new RelayPool([a, b]);
        double? fast = 5, slow = 80;
        Task<Uri> Select() => pool.SelectAsync((url, _) => Task.FromResult(url == a ? fast : slow),
            _ => { }, CancellationToken.None);
        Assert.Equal(a, await Select());
        pool.Penalize(a);
        Assert.Equal(b, await Select());
        slow = null;
        Assert.Equal(a, await Select());
        fast = null;
        await Assert.ThrowsAsync<IOException>(Select);
        slow = 10;
        Assert.Equal(b, await Select());
    }

    [Fact]
    public void TrustedRelayListIsBoundedAndCannotDowngrade()
    {
        var primary = new Uri("tls://one.example:443");
        Assert.Equal(3, RelayPolicy.Endpoints(primary, ["wss://two.example/t", "quic://three.example:443"]).Length);
        foreach (var bad in new[] { "tcp://two.example:8443", "file:///tmp/x", "ws://two.example/t",
                     "tls://one.example:443", "wss://name:secret@two.example/t" })
            Assert.Throws<ArgumentException>(() => RelayPolicy.Endpoints(primary, [bad]));
        Assert.Throws<ArgumentException>(() => RelayPolicy.Endpoints(primary,
            ["tls://a:1", "tls://b:2", "tls://c:3", "tls://d:4"]));
    }
}

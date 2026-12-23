using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class RelayPoolTests
{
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

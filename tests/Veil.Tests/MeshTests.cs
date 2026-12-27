using Veil.Mesh;
using Xunit;

namespace Veil.Tests;

public class MeshTests
{
    static string Key(int id) => Convert.ToBase64String(Enumerable.Repeat((byte)id, 32).ToArray());

    [Fact]
    public void JoinByKeyAndIgnorePeersRemovedDuringRead()
    {
        var peers = WireGuard.Parse($"{Key(1)}\t192.0.2.1:123\n{Key(2)}\t[2001:db8::1]:456\n{Key(3)}\t(none)\n{Key(4)}\t(none)",
            $"{Key(2)}\t0\n{Key(3)}\t0\n{Key(1)}\t100");
        Assert.Equal(3, peers.Count);
        Assert.Equal(456, peers[Key(2)].Endpoint!.Port);
        Assert.Equal("fresh", peers[Key(1)].State(280));
        Assert.Equal("stale", peers[Key(1)].State(281));
        Assert.Equal("stale", peers[Key(1)].State(99));
        Assert.Equal("never", peers[Key(2)].State(100));
        Assert.Equal("missing", peers[Key(3)].State(100));
    }

    [Theory]
    [InlineData("all")]
    [InlineData("-h")]
    [InlineData("wg0;echo")]
    [InlineData("wg0\n")]
    public void RestrictInterfaces(string device) => Assert.False(WireGuard.ValidDevice(device));

    [Fact]
    public void RefuseInvalidSnapshots()
    {
        Assert.Throws<InvalidDataException>(() => WireGuard.Rows("unstructured"));
        Assert.Throws<InvalidDataException>(() => WireGuard.Rows($"{Key(1)}\ta\n{Key(1)}\tb"));
        Assert.Throws<InvalidDataException>(() => WireGuard.Parse($"{Key(1)}\t(none)", $"{Key(1)}\t-1"));
        Assert.Null(WireGuard.ParseEndpoint("127.0.0.1:123"));
        Assert.Null(WireGuard.ParseEndpoint("192.0.2.1:0"));
    }

    [Fact]
    public void DampFlapsButWithdrawWithoutWaitingForFailuresOnExpiry()
    {
        var link = new LinkHealth();
        Assert.False(link.Observe(true, true));
        Assert.False(link.Observe(true, false));
        Assert.False(link.Observe(true, true));
        Assert.False(link.Observe(true, true));
        Assert.True(link.Observe(true, true));
        Assert.True(link.Observe(true, false));
        Assert.True(link.Observe(true, true));
        Assert.True(link.Observe(true, false));
        Assert.False(link.Observe(true, false));
        for (int i = 0; i < 3; i++) link.Observe(true, true);
        Assert.True(link.Direct);
        Assert.False(link.Observe(false, true));
        Assert.False(link.Observe(true, true));
    }
}

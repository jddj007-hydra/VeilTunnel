using Veil.Agent;
using Xunit;

namespace Veil.Tests;

public class MeshRouteTests
{
    private static MeshLink Link(int n, string subnet = "") => new()
    {
        PublicKey = Convert.ToBase64String(Enumerable.Repeat((byte)n, 32).ToArray()),
        Probe = $"10.221.0.{n}", Subnet = subnet
    };

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("192.168.1.1/24")]
    [InlineData("10.221.0.0/24")]
    [InlineData("203.0.113.0/24")]
    [InlineData("::/0")]
    [InlineData("10.0.0.0/8")]
    public void RejectUnapprovedRoutes(string subnet)
    {
        var options = new MeshOptions { Interface = "mesh", FallbackInterface = "wg0", Links = [Link(1, subnet)] };
        Assert.False(options.Valid());
    }

    [Fact]
    public void RejectDuplicatesAndOverlaps()
    {
        var options = new MeshOptions { Interface = "mesh", Links = [Link(1)] };
        Assert.True(options.Valid());
        options.Links.Add(Link(1));
        Assert.False(options.Valid());
        options.Links = [Link(1, "192.168.1.0/24"), Link(2, "192.168.2.0/24")];
        Assert.False(options.Valid());
        options.FallbackInterface = "wg0";
        Assert.True(options.Valid());
        options.Links[1].Subnet = "192.168.1.128/25";
        Assert.False(options.Valid());
    }
}

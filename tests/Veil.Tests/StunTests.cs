using System.Net;
using System.Net.Sockets;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class StunTests
{
    [Fact]
    public void ParsesRfc5769BindingResponse()
    {
        var data = Convert.FromHexString("0101003c2112a442b7e7a701bc34d686fa87dfae" +
            "8022000b7465737420766563746f7220002000080001a147e112a643" +
            "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96");
        Assert.Equal(IPEndPoint.Parse("192.0.2.1:32853"), StunBinding.Parse(data, data[..20]));
    }

    internal static UdpClient Local() => new(new IPEndPoint(IPAddress.Loopback, 0));

    internal static async Task ReflectAsync(UdpClient stun, CancellationToken ct, bool changePort = false)
    {
        var packet = await stun.ReceiveAsync(ct);
        var reply = packet.Buffer.Concat(new byte[] { 0, 32, 0, 8, 0, 1, 0, 0, 127, 0, 0, 1 }).ToArray();
        reply[0] = 1;
        reply[3] = 12;
        var port = packet.RemoteEndPoint.Port;
        if (changePort)
        {
            // Windows can allocate adjacent UDP ports. A simulated mapping equal to
            // the reflector itself is deliberately rejected by the production check.
            var reflectorPort = ((IPEndPoint)stun.Client.LocalEndPoint!).Port;
            port = Enumerable.Range(20000, 3).First(p => p != port && p != reflectorPort);
        }
        reply[26] = (byte)(port >> 8);
        reply[27] = (byte)port;
        for (var i = 0; i < 6; i++) reply[26 + i] ^= reply[i < 2 ? 4 + i : 2 + i];
        await stun.SendAsync(reply, packet.RemoteEndPoint, ct);
    }

    [Fact]
    public async Task BindingKeepsTheOriginalSocket()
    {
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stun = Local();
        using var endpoint = Local();
        var response = ReflectAsync(stun, timer.Token);
        var mapped = await StunBinding.DiscoverAsync(endpoint.Client, (IPEndPoint)stun.Client.LocalEndPoint!, timer.Token);
        await response;
        Assert.Equal(endpoint.Client.LocalEndPoint, mapped);
        await endpoint.SendAsync(new byte[] { 3 }, (IPEndPoint)stun.Client.LocalEndPoint!, timer.Token);
        Assert.Equal(mapped, (await stun.ReceiveAsync(timer.Token)).RemoteEndPoint);
    }

    [Fact]
    public async Task WrongSourceAndNoResponseTimeOut()
    {
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stun = Local();
        using var endpoint = Local();
        using var other = Local();
        var attempt = StunBinding.DiscoverAsync(endpoint.Client, (IPEndPoint)stun.Client.LocalEndPoint!, timer.Token);
        var packet = await stun.ReceiveAsync(timer.Token);
        var reply = packet.Buffer.Concat(Convert.FromHexString("002000080001abcd12345678")).ToArray();
        reply[0] = 1;
        reply[3] = 12;
        Assert.NotNull(StunBinding.Parse(reply, packet.Buffer));
        await other.SendAsync(reply, packet.RemoteEndPoint, timer.Token);
        reply[8] ^= 1;
        Assert.Null(StunBinding.Parse(reply, packet.Buffer));
        reply[8] ^= 1;
        reply[23] = 9;
        Assert.Null(StunBinding.Parse(reply, packet.Buffer));
        Assert.Null(await attempt);
    }

    [Theory]
    [InlineData("127.0.0.1:1234")]
    [InlineData("192.168.1.2:50000")]
    [InlineData("169.254.169.254:8080")]
    [InlineData("100.64.0.1:23456")]
    [InlineData("224.0.0.1:9000")]
    [InlineData("1.1.1.1:53")]
    public void RejectNonPublicOrPrivilegedCandidates(string value) =>
        Assert.False(StunBinding.Allowed(IPEndPoint.Parse(value), IPEndPoint.Parse("1.1.1.1:3478"), false));
}

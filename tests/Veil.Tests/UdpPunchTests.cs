using System.Net;
using System.Security.Cryptography;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class UdpPunchTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProbeRequiresMatchingSessionAndPreservesMapping(bool sameTicket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        using var stun = StunTests.Local();
        var server = (IPEndPoint)stun.Client.LocalEndPoint!;
        var first = StunTests.ReflectAsync(stun, ct);
        using var client = await UdpPunch.CreateAsync(server, true, ct);
        await first;
        var second = StunTests.ReflectAsync(stun, ct);
        using var agent = await UdpPunch.CreateAsync(server, true, ct);
        await second;
        Assert.NotNull(client);
        Assert.NotNull(agent);
        var ticket = RandomNumberGenerator.GetBytes(32);
        var result = await Task.WhenAll(agent.ProbeAsync(client.Mapped, ticket, true, ct),
            client.ProbeAsync(agent.Mapped, sameTicket ? ticket : RandomNumberGenerator.GetBytes(32), false, ct));
        Assert.All(result, ok => Assert.Equal(sameTicket, ok));
        Assert.Equal(client.Mapped, client.External.LocalEndPoint);
        Assert.Equal(agent.Mapped, agent.External.LocalEndPoint);
    }
}

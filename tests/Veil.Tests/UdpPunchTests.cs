using System.Net;
using System.Security.Cryptography;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class UdpPunchTests
{
    [Theory]
    [InlineData(false, "same")]
    [InlineData(true, "different")]
    public async Task ComparingMappingsNeverReplacesTheFirstObservation(bool changePort, string expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ct = timeout.Token;
        using var primary = StunTests.Local();
        using var secondary = StunTests.Local();
        var server = (IPEndPoint)primary.Client.LocalEndPoint!;
        var first = StunTests.ReflectAsync(primary, ct);
        using var client = await UdpPunch.CreateAsync(server, true, ct);
        await first;
        Assert.NotNull(client);
        var original = client.Mapped;
        Assert.Equal("unknown", await client.CompareAsync(server, ct));
        var second = StunTests.ReflectAsync(secondary, ct, changePort);
        Assert.Equal(expected, await client.CompareAsync((IPEndPoint)secondary.Client.LocalEndPoint!, ct));
        await second;
        Assert.Equal(original, client.Mapped);
    }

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
        // Discover can retransmit under CPU load. Keep a delayed client request
        // from consuming the one-shot reflector intended for the agent.
        using var agentStun = StunTests.Local();
        var second = StunTests.ReflectAsync(agentStun, ct);
        using var agent = await UdpPunch.CreateAsync((IPEndPoint)agentStun.Client.LocalEndPoint!, true, ct);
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

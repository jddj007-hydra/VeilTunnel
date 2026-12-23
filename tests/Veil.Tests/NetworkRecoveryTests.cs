using Veil.Client;
using Xunit;

namespace Veil.Tests;

public sealed class NetworkRecoveryTests
{
    [Fact]
    public void ProbeFailureOrCandidateChangeRestartsConfirmation()
    {
        var r = new NetworkRecovery(TimeSpan.FromSeconds(1));
        Assert.False(r.Observe("stun", true));
        Assert.False(r.Observe("stun", false));
        Assert.False(r.Observe("stun", true));
        Assert.False(r.Observe("ipv6", true));
        Assert.True(r.Observe("ipv6", true));
        Assert.False(r.Observe("ipv6", true));
        r.NextDelay(TimeSpan.Zero, false, 1);
        Assert.False(r.Observe("ipv6", true));
    }

    [Fact]
    public void FlapsBackOffButStableSessionsAndPlannedChangesReset()
    {
        var r = new NetworkRecovery(TimeSpan.FromSeconds(2));
        double Next(int seconds = 0, bool upgrade = false, double sample = 1) =>
            r.NextDelay(TimeSpan.FromSeconds(seconds), upgrade, sample).TotalSeconds;
        Assert.Equal(2, Next());
        Assert.Equal(4, Next(3));
        Assert.InRange(Next(0, false, 0), 6.39, 6.41);
        for (int i = 0; i < 20; i++) Assert.InRange(Next(), 16, 60);
        Assert.Equal(60, Next());
        Assert.Equal(2, Next(30));
        Assert.Equal(2, Next(5, true));
        Assert.Equal(2, Next());
        Assert.True(new NetworkRecovery(TimeSpan.Zero).NextDelay(TimeSpan.Zero, false, 0) > TimeSpan.Zero);
    }
}

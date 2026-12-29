using System.Diagnostics;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class PacketPacerTests
{
    [Fact]
    public void IdleCreditIsCappedAndPacketDebtSurvivesAnEarlyWake()
    {
        using var pacer = new PacketPacer(10000, new PacketQueue(8, true));
        long now = Stopwatch.Frequency;
        Assert.InRange(pacer.Budget(now), 10000, 10001);
        for (int i = 0; i < 9; i++) pacer.Charge(1120);
        Assert.InRange(pacer.Budget(now), -82, -80);
        Assert.InRange(pacer.Budget(now + Stopwatch.Frequency / 250), 4918, 4922);
        Assert.InRange(pacer.Budget(60 * Stopwatch.Frequency), 10000, 10001);
    }

    [Fact]
    public void BothRateLimitsGiveBoundedCreditAndRecoverAfterDebt()
    {
        long now = Stopwatch.Frequency * 10;
        using var slow = new PacketPacer(64, new PacketQueue(8, true));
        Assert.InRange(slow.Budget(now), 64, 65);
        slow.Charge(1120);
        Assert.InRange(slow.Budget(now), -1057, -1056);
        Assert.InRange(slow.Budget(now + Stopwatch.Frequency / 10), -257, -256);
        Assert.InRange(slow.Budget(now + Stopwatch.Frequency), 64, 65);

        using var fast = new PacketPacer(10_000_000, new PacketQueue(8, true));
        Assert.InRange(fast.Budget(now), 9_999_800, 10_000_001);
        fast.Charge(8 * 1150);
        Assert.InRange(fast.Budget(now), 9_990_400, 9_990_801);
    }

    [Fact]
    public async Task TimerWakesAnIdleReaderAndWaitRemainsCancellable()
    {
        var queue = new PacketQueue(8, true);
        using var pacer = new PacketPacer(64, queue);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        pacer.WakeAfter(80);
        Assert.True(await queue.WaitAsync(limit.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            queue.WaitAsync(new CancellationToken(true)).AsTask());
    }
}

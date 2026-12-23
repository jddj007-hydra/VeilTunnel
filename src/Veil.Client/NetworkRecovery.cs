namespace Veil.Client;

// One instance per client. Flapping sessions count as failures until a
// connection has stayed up for 30 seconds, or a planned upgrade is ready.
internal sealed class NetworkRecovery(TimeSpan configured)
{
    private int _failures;
    private string? _confirmed;

    public bool Observe(string? candidate, bool success)
    {
        bool ready = success && candidate != null && _confirmed == candidate;
        _confirmed = success && !ready ? candidate : null;
        return ready;
    }

    internal TimeSpan NextDelay(TimeSpan uptime, bool upgrade, double sample)
    {
        _confirmed = null;
        if (upgrade || uptime >= TimeSpan.FromSeconds(30)) _failures = 0;
        double initial = Math.Max(.25, configured.TotalSeconds);
        double cap = Math.Max(initial, 60);
        double seconds = Math.Min(cap, initial * (1 << _failures));
        if (_failures > 0) seconds *= 0.8 + 0.2 * Math.Clamp(sample, 0, 1);
        if (!upgrade) _failures = Math.Min(8, _failures + 1);
        return TimeSpan.FromSeconds(seconds);
    }
}

namespace Veil.Client;

// Serialized by the network session. Samples cover transport, authorization,
// pairing and the end-to-end route confirmation, never application traffic.
internal sealed class RelayPool(Uri[] endpoints)
{
    private sealed class Score(Uri endpoint)
    {
        internal readonly Uri Url = endpoint;
        internal double? Latency;
        internal int Failures;
        internal int Cooldown;
    }

    private readonly Score[] _scores = endpoints.Select(url => new Score(url)).ToArray();

    internal void Penalize(Uri url) => _scores.First(s => s.Url == url).Cooldown = 2;

    private async Task SampleAsync(Func<Uri, CancellationToken, Task<double?>> measure,
        Action<string> report, CancellationToken ct)
    {
        var samples = await Task.WhenAll(_scores.Select(s => measure(s.Url, ct)));
        ct.ThrowIfCancellationRequested();
        for (var i = 0; i < samples.Length; ++i)
        {
            var score = _scores[i];
            if (samples[i] is double ms)
            {
                score.Latency = score.Latency is double prior ? prior * .7 + ms * .3 : ms;
                score.Failures = 0;
            }
            else score.Failures++;
            report($"VeilNet relay={score.Url.Authority} healthy={score.Failures == 0} " +
                   $"pairMs={samples[i]:0.0} ewmaMs={score.Latency:0.0} failures={score.Failures}");
        }
    }

    internal async Task<Uri> SelectAsync(Func<Uri, CancellationToken, Task<double?>> measure,
        Action<string> report, CancellationToken ct)
    {
        await SampleAsync(measure, report, ct);
        var selected = _scores.Where(s => s.Failures == 0)
            .OrderBy(s => s.Cooldown).ThenBy(s => s.Latency).FirstOrDefault();
        foreach (var s in _scores) if (s.Cooldown > 0) s.Cooldown--;
        return selected?.Url ?? throw new IOException("No authenticated VeilNet relay available");
    }

    internal async Task MonitorAsync(Uri active, Func<Uri, CancellationToken, Task<double?>> measure,
        Action<string> report, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(ct))
        {
            await SampleAsync(measure, report, ct);
            // Do not tear down a working TUN merely for small latency gains,
            // or when every probe failed (e.g. no free agent session).
            if (_scores.First(s => s.Url == active).Failures >= 2 && _scores.Any(s => s.Failures == 0))
                return;
        }
    }
}

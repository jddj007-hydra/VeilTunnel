using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;
using Veil.Mesh;

namespace Veil.Server.Relay;

public sealed class MeshHubOptions
{
    public string Interface { get; set; } = "";
    public List<MeshPair> Pairs { get; set; } = [];
}

public sealed class MeshPair
{
    public string A { get; set; } = "";
    public string B { get; set; } = "";
}

// No public discovery API. Only registered agents that negotiated mesh receive leases.
internal sealed class MeshPublisher(IOptionsMonitor<VeilRelayOptions> options,
    VeilRelayRegistry registry, ILogger<MeshPublisher> log) : BackgroundService
{
    internal static Dictionary<string, List<RelayProtocol.Candidate>> Select(
        VeilRelayOptions config, IReadOnlyDictionary<string, Observation> peers, long now)
    {
        var result = new Dictionary<string, List<RelayProtocol.Candidate>>(StringComparer.OrdinalIgnoreCase);
        if (config.Mesh is not { } hub) return result;
        var sites = config.Sites.ToDictionary(s => s.Id.Trim(), StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var site in sites.Values.Where(s => !string.IsNullOrEmpty(s.WgPublicKey)))
            if (!WireGuard.ValidKey(site.WgPublicKey) || !keys.Add(site.WgPublicKey))
                throw new InvalidDataException("Duplicate or invalid site key");

        foreach (var pair in hub.Pairs)
        {
            if (!sites.TryGetValue(pair.A, out var a) || !sites.TryGetValue(pair.B, out var b)
                || a == b || a.WgPublicKey.Length == 0 || b.WgPublicKey.Length == 0)
                throw new InvalidDataException("Invalid mesh pairing");
            if (!a.Enabled || !b.Enabled) continue;
            Add(a, b);
            Add(b, a);
        }
        return result;

        void Add(RelaySiteOptions site, RelaySiteOptions remote)
        {
            if (!peers.TryGetValue(remote.WgPublicKey, out var record) || record.State(now) != "fresh") return;
            if (!result.TryGetValue(site.Id.Trim(), out var list)) result[site.Id.Trim()] = list = [];
            if (list.Count >= 32 || list.Any(p => p.Key == remote.WgPublicKey))
                throw new InvalidDataException("Duplicate or excessive mesh pairing");
            list.Add(new(remote.WgPublicKey, record.Endpoint!.ToString(), Math.Min(now + 18, record.Handshake + 180)));
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            var config = options.CurrentValue;
            if (config.Mesh is not { } hub) continue;
            try
            {
                var peers = await WireGuard.ReadAsync(hub.Interface, stoppingToken);
                var leases = Select(config, peers, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                await Parallel.ForEachAsync(leases, stoppingToken, async (entry, ct) =>
                {
                    if (registry.GetOnlineAgent(entry.Key) is not { MeshReady: true } handle ||
                        !ReferenceEquals(options.CurrentValue, config)) return;
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    deadline.CancelAfter(TimeSpan.FromSeconds(2));
                    try
                    {
                        var frame = RelayProtocol.EncodeJsonFrame(RelayProtocol.MsgMeshCandidates, entry.Value);
                        await handle.Channel.SendSealedAsync(frame, deadline.Token);
                    }
                    catch (Exception e) when (!ct.IsCancellationRequested)
                    {
                        log.LogDebug("Mesh control unavailable ({Kind})", e.GetType().Name);
                    }
                });
            }
            catch (Exception e) when (!stoppingToken.IsCancellationRequested)
            {
                log.LogWarning("Mesh discovery unavailable ({Kind}); existing leases expire", e.GetType().Name);
            }
        }
    }
}

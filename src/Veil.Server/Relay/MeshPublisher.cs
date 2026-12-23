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
        Validate(config);
        var sites = config.Sites.ToDictionary(s => s.Id.Trim(), StringComparer.OrdinalIgnoreCase);
        foreach (var pair in hub.Pairs)
        {
            var a = sites[pair.A];
            var b = sites[pair.B];
            if (!a.Enabled || !b.Enabled) continue;
            Add(a, b);
            Add(b, a);
        }
        return result;

        void Add(RelaySiteOptions site, RelaySiteOptions remote)
        {
            if (!peers.TryGetValue(remote.WgPublicKey, out var record) || record.State(now) != "fresh") return;
            if (!result.TryGetValue(site.Id.Trim(), out var list)) result[site.Id.Trim()] = list = [];
            list.Add(new(remote.WgPublicKey, record.Endpoint!.ToString(), Math.Min(now + 18, record.Handshake + 180)));
        }
    }

    internal static void Validate(VeilRelayOptions config)
    {
        if (config.Mesh is not { } hub) return;
        if (!WireGuard.ValidDevice(hub.Interface)) throw new InvalidDataException("Invalid WG device");
        var sites = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var site in config.Sites)
        {
            if (string.IsNullOrWhiteSpace(site.Id) || !ids.Add(site.Id.Trim()))
                throw new InvalidDataException("Missing or duplicate site ID");
            if (string.IsNullOrEmpty(site.WgPublicKey)) continue;
            if (!WireGuard.ValidKey(site.WgPublicKey) || !keys.Add(site.WgPublicKey))
                throw new InvalidDataException("Duplicate or invalid site key");
            sites.Add(site.Id.Trim(), new(StringComparer.OrdinalIgnoreCase));
        }
        foreach (var pair in hub.Pairs)
        {
            if (!sites.TryGetValue(pair.A, out var a) || !sites.TryGetValue(pair.B, out var b)
                || a == b || !a.Add(pair.B) || !b.Add(pair.A) || a.Count > 32 || b.Count > 32)
                throw new InvalidDataException("Unknown, duplicate, self or excessive mesh pairing");
        }
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        Validate(options.CurrentValue);
        return base.StartAsync(cancellationToken);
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
                Validate(config);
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

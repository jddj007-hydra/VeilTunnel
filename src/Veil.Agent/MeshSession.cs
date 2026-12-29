using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Veil.Core;
using Veil.Mesh;

namespace Veil.Agent;

public sealed class MeshOptions
{
    public string Interface { get; set; } = "";
    public string FallbackInterface { get; set; } = "";
    public List<string> FallbackInterfaces { get; set; } = [];
    public List<MeshLink> Links { get; set; } = [];

    public IEnumerable<string> AllFallbackInterfaces()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(FallbackInterface) && seen.Add(FallbackInterface))
            yield return FallbackInterface;
        foreach (var iface in FallbackInterfaces)
            if (!string.IsNullOrEmpty(iface) && seen.Add(iface))
                yield return iface;
    }

    public bool Valid()
    {
        var keys = new HashSet<string>();
        var probes = new HashSet<string>();
        return WireGuard.ValidDevice(Interface) && Links.Count is > 0 and <= 32 &&
            Links.All(link => WireGuard.ValidKey(link.PublicKey) && keys.Add(link.PublicKey)
                && IPAddress.TryParse(link.Probe, out var ip)
                && ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == link.Probe
                && WireGuard.ParseEndpoint(link.Probe + ":1") != null && probes.Add(link.Probe))
            && MeshRoute.Valid(this);
    }
}

public sealed class MeshLink
{
    public string PublicKey { get; set; } = "";
    public string Subnet { get; set; } = "";
    public List<string> Subnets { get; set; } = [];
    public string Probe { get; set; } = "";

    public IEnumerable<string> AllSubnets()
    {
        if (!string.IsNullOrEmpty(Subnet)) yield return Subnet;
        foreach (var s in Subnets)
            if (!string.IsNullOrEmpty(s)) yield return s;
    }
}

// Leases are scoped to a single authenticated control connection. No peer creation,
// shell commands or network routes are accepted from the relay.
internal sealed class MeshSession(MeshOptions options, ILogger log)
{
    private volatile RelayProtocol.Candidate[] _leases = [];

    public void Receive(ReadOnlySpan<byte> frame)
    {
        if (RelayProtocol.TryDecodeJsonFrame<RelayProtocol.Candidate[]>(frame, RelayProtocol.MsgMeshCandidates,
            out var candidates, out _) && candidates is { Length: <= 32 } && candidates.All(c => c != null))
            _leases = candidates;
    }

    public Task RunAsync(CancellationToken ct) =>
        Task.WhenAll(options.Links.Select((link, index) => MonitorAsync(link, index, ct)));

    private async Task MonitorAsync(MeshLink link, int index, CancellationToken ct)
    {
        var route = new MeshRoute(options, link, log);
        try
        {
            await route.ApplyAsync(false, ct);
            await ProbeLoopAsync(link, index, route, ct);
        }
        finally
        {
            await route.ApplyAsync(false, CancellationToken.None);
        }
    }

    private async Task ProbeLoopAsync(MeshLink link, int index, MeshRoute route, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        var health = new LinkHealth();
        bool? previous = null;
        bool? lastDirect = null;
        while (await timer.WaitForNextTickAsync(ct))
        {
            bool reachable = false;
            long expires = 0;
            try
            {
                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var candidate = _leases.SingleOrDefault(c => c.Key == link.PublicKey);
                if (candidate != null && candidate.Expires > now && candidate.Expires <= now + 20 &&
                    WireGuard.ParseEndpoint(candidate.Endpoint) is { } endpoint)
                {
                    expires = candidate.Expires;
                    reachable = await ProbeAsync(link, endpoint, ct);
                }
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                log.LogDebug("Mesh probe failed ({Kind})", e.GetType().Name);
            }
            if (previous != reachable)
                log.LogInformation("Mesh link {Index} reachable={Reachable}", index, reachable);
            previous = reachable;
            var direct = health.Observe(expires > DateTimeOffset.UtcNow.ToUnixTimeSeconds(), reachable);
            if (direct != lastDirect)
                log.LogInformation("Mesh link {Index} directReady={Direct}", index, direct);
            lastDirect = direct;
            await route.ApplyAsync(direct, ct);
        }
    }

    private async Task<bool> ProbeAsync(MeshLink link, IPEndPoint endpoint, CancellationToken ct)
    {
        var device = options.Interface;
        var allowed = WireGuard.Rows(await WireGuard.RunAsync("wg", ct, "show", device, "allowed-ips"));
        var expected = new HashSet<string> { link.Probe + "/32" };
        foreach (var subnet in link.AllSubnets()) expected.Add(subnet);
        if (!allowed.TryGetValue(link.PublicKey, out var prefixes) ||
            !expected.SetEquals(prefixes.Split(new[] { ' ', '\t', ',' }, StringSplitOptions.RemoveEmptyEntries)))
            throw new InvalidDataException("Expected dedicated WireGuard probe peer");

        // Once connected prefer WireGuard's own roaming address over the hub mapping.
        var peers = await WireGuard.ReadAsync(device, ct);
        if (!peers.TryGetValue(link.PublicKey, out var peer)) return false;
        if (!endpoint.Equals(peer.Endpoint) && peer.State(DateTimeOffset.UtcNow.ToUnixTimeSeconds()) != "fresh")
            await WireGuard.RunAsync("wg", ct, "set", device, "peer", link.PublicKey, "endpoint", endpoint.ToString());

        // The /32 plus -I force this ping through the pinned peer, never through the hub.
        await WireGuard.RunAsync("ping", ct, "-n", "-4", "-I", device, "-c", "1", "-W", "1", link.Probe);
        var after = await WireGuard.ReadAsync(device, ct);
        return after.TryGetValue(link.PublicKey, out var proof) &&
            proof.State(DateTimeOffset.UtcNow.ToUnixTimeSeconds()) == "fresh";
    }
}

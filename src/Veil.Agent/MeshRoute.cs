using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Veil.Mesh;

namespace Veil.Agent;

// Reserve protocol 242 and metric 42 on the dedicated mesh device. Never
// replace a route, modify the main WG interface or learn a prefix remotely.
public sealed class MeshRoute(MeshOptions options, MeshLink link, ILogger log)
{
    private const int Metric = 42;
    private const string Protocol = "242";
    private bool? _installed;

    public static bool Valid(MeshOptions options)
    {
        var fallbacks = options.AllFallbackInterfaces().ToArray();
        var ranges = new List<IPNetwork>();
        foreach (var link in options.Links)
        {
            foreach (var subnet in link.AllSubnets())
            {
                if (fallbacks.Length == 0 ||
                    fallbacks.Any(f => !WireGuard.ValidDevice(f) || f == options.Interface) ||
                    !IPNetwork.TryParse(subnet, out var range) || range.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
                    range.PrefixLength is < 16 or > 30 || range.ToString() != subnet) return false;
                var bytes = range.BaseAddress.GetAddressBytes();
                if (!(bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
                    bytes[0] == 192 && bytes[1] == 168)) return false;
                if (options.Links.Any(l => range.Contains(IPAddress.Parse(l.Probe))) ||
                    ranges.Any(r => r.Contains(range.BaseAddress) || range.Contains(r.BaseAddress))) return false;
                ranges.Add(range);
            }
        }
        return true;
    }

    public static (bool Found, bool Fallback) InspectRouteJson(string json, string meshInterface, string fallbackInterface)
        => InspectRouteJson(json, meshInterface, [fallbackInterface]);

    public static (bool Found, bool Fallback) InspectRouteJson(string json, string meshInterface, IReadOnlyCollection<string> fallbackInterfaces)
    {
        using var rows = JsonDocument.Parse(json);
        var found = false;
        var fallback = false;
        foreach (var row in rows.RootElement.EnumerateArray())
        {
            if (!row.TryGetProperty("metric", out var metric)) continue;
            var metricValue = metric.GetInt32();
            if (row.TryGetProperty("dev", out var device))
            {
                var devName = device.GetString();
                if (devName == meshInterface && metricValue == Metric &&
                    row.TryGetProperty("protocol", out var proto) && proto.ToString() == Protocol)
                    found = true;
                if (devName != null && fallbackInterfaces.Contains(devName) && metricValue > Metric &&
                    !row.TryGetProperty("gateway", out _))
                    fallback = true;
            }
            else if (metricValue > Metric && row.TryGetProperty("nexthops", out var hops) && hops.ValueKind == JsonValueKind.Array)
            {
                foreach (var hop in hops.EnumerateArray())
                {
                    if (hop.TryGetProperty("dev", out var hopDev) &&
                        hopDev.GetString() is { } hopName && fallbackInterfaces.Contains(hopName) &&
                        !hop.TryGetProperty("gateway", out _))
                        fallback = true;
                }
            }
        }
        return (found, fallback);
    }

    public async Task ApplyAsync(bool direct, CancellationToken ct)
    {
        var subnets = link.AllSubnets().ToList();
        if (subnets.Count == 0) return;
        var fallbacks = options.AllFallbackInterfaces().ToArray();
        try
        {
            var allWant = true;
            var anyFallback = false;
            foreach (var subnet in subnets)
            {
                var json = await WireGuard.RunAsync("ip", ct, "-j", "-4", "route", "show", "exact", subnet);
                var (found, fallback) = InspectRouteJson(json, options.Interface, fallbacks);
                if (fallback) anyFallback = true;
                var want = direct && fallback;
                if (!want) allWant = false;
                if (want != found)
                    await WireGuard.RunAsync("ip", ct, "-4", "route", want ? "add" : "del", subnet,
                        "dev", options.Interface, "metric", "42", "proto", Protocol);
            }
            if (allWant != _installed)
                log.LogInformation("Mesh preferred route installed={Installed} fallbackPresent={Fallback}", allWant, anyFallback);
            _installed = allWant;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            log.LogWarning("Mesh route reconciliation failed ({Kind}); check reserved route", e.GetType().Name);
        }
    }
}

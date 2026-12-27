using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Veil.Mesh;

namespace Veil.Agent;

// Reserve protocol 242 and metric 42 on the dedicated mesh device. Never
// replace a route, modify the main WG interface or learn a prefix remotely.
internal sealed class MeshRoute(MeshOptions options, MeshLink link, ILogger log)
{
    private const int Metric = 42;
    private const string Protocol = "242";
    private bool? _installed;

    public static bool Valid(MeshOptions options)
    {
        var ranges = new List<IPNetwork>();
        foreach (var link in options.Links)
        {
            if (string.IsNullOrEmpty(link.Subnet)) continue;
            if (!WireGuard.ValidDevice(options.FallbackInterface) || options.FallbackInterface == options.Interface ||
                !IPNetwork.TryParse(link.Subnet, out var range) || range.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
                range.PrefixLength is < 16 or > 30 || range.ToString() != link.Subnet) return false;
            var bytes = range.BaseAddress.GetAddressBytes();
            if (!(bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
                bytes[0] == 192 && bytes[1] == 168)) return false;
            if (options.Links.Any(l => range.Contains(IPAddress.Parse(l.Probe))) ||
                ranges.Any(r => r.Contains(range.BaseAddress) || range.Contains(r.BaseAddress))) return false;
            ranges.Add(range);
        }
        return true;
    }

    public async Task ApplyAsync(bool direct, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(link.Subnet)) return;
        try
        {
            var json = await WireGuard.RunAsync("ip", ct, "-j", "-4", "route", "show", "exact", link.Subnet);
            using var rows = JsonDocument.Parse(json);
            var found = false;
            var fallback = false;
            foreach (var row in rows.RootElement.EnumerateArray())
            {
                if (!row.TryGetProperty("dev", out var device) || !row.TryGetProperty("metric", out var metric)) continue;
                if (device.GetString() == options.Interface && metric.GetInt32() == Metric &&
                    row.TryGetProperty("protocol", out var proto) && proto.ToString() == Protocol)
                    found = true;
                if (device.GetString() == options.FallbackInterface && metric.GetInt32() > Metric &&
                    !row.TryGetProperty("gateway", out _)) fallback = true;
            }
            var want = direct && fallback;
            if (want != found)
                await WireGuard.RunAsync("ip", ct, "-4", "route", want ? "add" : "del", link.Subnet,
                    "dev", options.Interface, "metric", "42", "proto", Protocol);
            if (want != _installed)
                log.LogInformation("Mesh preferred route installed={Installed} fallbackPresent={Fallback}", want, fallback);
            _installed = want;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            log.LogWarning("Mesh route reconciliation failed ({Kind}); check reserved route", e.GetType().Name);
        }
    }
}

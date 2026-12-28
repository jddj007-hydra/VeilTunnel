using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;

namespace Veil.Mesh;

internal sealed record Observation(IPEndPoint? Endpoint, long Handshake)
{
    public string State(long now) => Endpoint is null ? "missing" :
        Handshake == 0 ? "never" : Handshake > now || now - Handshake > 180 ? "stale" : "fresh";
}

// Use individual wg selectors. 'showconf' and 'dump' can contain private material.
internal static class WireGuard
{
    public static bool ValidDevice(string? device) =>
        device is not null && device != "all" &&
        Regex.IsMatch(device, @"\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}\z");

    public static bool ValidKey(string? key)
    {
        Span<byte> bytes = stackalloc byte[32];
        return key is { Length: 44 } && Convert.TryFromBase64String(key, bytes, out var n)
            && n == 32 && bytes.ContainsAnyExcept((byte)0) && Convert.ToBase64String(bytes) == key;
    }

    public static IPEndPoint? ParseEndpoint(string? value)
    {
        if (value is null || !IPEndPoint.TryParse(value, out var address) || address.Port == 0)
            return null;
        var ip = address.Address;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6Multicast ||
            ip.IsIPv6LinkLocal || ip.GetAddressBytes()[0] is 0 or >= 224 && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return null;
        return new IPEndPoint(ip, address.Port);
    }

    public static Dictionary<string, string> Rows(string output)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var row = line.TrimEnd('\r').Split('\t', 2);
            if (row.Length != 2 || !ValidKey(row[0]) || !result.TryAdd(row[0], row[1]))
                throw new InvalidDataException("Invalid WireGuard peer row");
        }
        return result;
    }

    public static Dictionary<string, Observation> Parse(string endpoints, string handshakes)
    {
        var peers = Rows(endpoints);
        var times = Rows(handshakes);
        var result = new Dictionary<string, Observation>(StringComparer.Ordinal);
        foreach (var (key, value) in peers)
        {
            if (!times.TryGetValue(key, out var time)) continue; // removed between reads
            if (!long.TryParse(time, out var stamp) || stamp < 0)
                throw new InvalidDataException("Invalid WireGuard handshake timestamp");
            result.Add(key, new Observation(ParseEndpoint(value), stamp));
        }
        return result;
    }

    public static async Task<Dictionary<string, Observation>> ReadAsync(string device, CancellationToken ct)
    {
        if (!ValidDevice(device)) throw new ArgumentException("Invalid WireGuard interface");
        return Parse(await RunAsync("wg", ct, "show", device, "endpoints"),
            await RunAsync("wg", ct, "show", device, "latest-handshakes"));
    }

    private static readonly string[] TrustedBinDirs = ["/usr/bin", "/bin", "/sbin", "/usr/sbin"];

    internal static string ResolveTool(string tool)
    {
        foreach (var dir in TrustedBinDirs)
        {
            var path = Path.Combine(dir, tool);
            if (File.Exists(path)) return path;
        }
        return "/usr/bin/" + tool;
    }

    // Executables and selectors are fixed by callers, never received from the network.
    public static async Task<string> RunAsync(string tool, CancellationToken ct, params string[] args)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Mesh requires Linux");
        var start = new ProcessStartInfo(ResolveTool(tool))
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        using var process = Process.Start(start) ?? throw new IOException("Cannot start network utility");
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            await Task.WhenAll(stdout, stderr);
            if (process.ExitCode != 0) throw new IOException($"{tool} exited {process.ExitCode}");
            return await stdout;
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }
}

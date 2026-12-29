#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Optional traffic-shaping padding mode negotiated during the Veil v2 E2E handshake.
/// Default (<see cref="None"/>) keeps the exact v1 wire format.
/// </summary>
internal enum PaddingMode : byte
{
    None = 0,
    Random = 1,
    Bucket = 2
}

internal static class TrafficProfile
{
    public const string DefaultContentType = "application/octet-stream";

    private static readonly HashSet<string> ForbiddenHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host",
        "Connection",
        "Keep-Alive",
        "Transfer-Encoding",
        "Content-Length",
        "Upgrade",
        "TE",
        "Trailers",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "Content-Type"
    };

    public static PaddingMode ParsePadding(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return PaddingMode.None;

        return value.Trim().ToLowerInvariant() switch
        {
            "none" or "off" or "0" => PaddingMode.None,
            "random" or "1" => PaddingMode.Random,
            "bucket" or "2" => PaddingMode.Bucket,
            _ => throw new ArgumentException($"Invalid padding mode '{value}'. Expected none, random, or bucket.")
        };
    }

    public static IReadOnlyDictionary<string, string>? FilterCustomHeaders(
        IReadOnlyDictionary<string, string>? headers)
    {
        if (headers is null || headers.Count == 0)
            return null;

        Dictionary<string, string>? filtered = null;
        foreach (var (name, value) in headers)
        {
            if (string.IsNullOrWhiteSpace(name) || value is null)
                continue;
            var trimmed = name.Trim();
            if (ForbiddenHeaders.Contains(trimmed))
                continue;
            if (trimmed.Contains('\r') || trimmed.Contains('\n') || value.Contains('\r') || value.Contains('\n'))
                continue;
            filtered ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            filtered[trimmed] = value;
        }
        return filtered;
    }

    public static TimeSpan ComputeJitteredDelay(TimeSpan baseInterval, int jitterPercent, double randomUnit)
    {
        if (baseInterval <= TimeSpan.Zero)
            baseInterval = TimeSpan.FromSeconds(1);
        var pct = Math.Clamp(jitterPercent, 0, 50);
        if (pct == 0)
            return baseInterval;

        var u = Math.Clamp(randomUnit, 0.0, 1.0);
        var factor = 1.0 + ((u * 2.0) - 1.0) * (pct / 100.0);
        var ms = Math.Max(1000.0, baseInterval.TotalMilliseconds * factor);
        return TimeSpan.FromMilliseconds(ms);
    }
}

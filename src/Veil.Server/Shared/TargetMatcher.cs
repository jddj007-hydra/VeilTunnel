using System.Net;
using System.Net.Sockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Strict endpoint parsing, loopback normalization, and CIDR-aware target allowlist matching.
///
/// Supported rule forms:
///   - "127.0.0.1:3389" / "localhost:3389" / "[::1]:3389"  (loopback aliases match one another)
///   - "192.168.10.21:3389"                                (exact host:port)
///   - "192.168.10.0/24:3389"                              (CIDR with exact port)
///   - "192.168.10.0/24:*"                                 (CIDR with any port — only when allowWildcardStar)
///   - "*:3389" or ":3389"                                 (any host on port — only when allowWildcardStar)
///   - "*"                                                 (any target — only when allowWildcardStar)
///
/// Agents MUST pass allowWildcardStar=false so a misconfigured agent can never become an open proxy.
/// </summary>
internal static class TargetMatcher
{
    public static bool IsNetwork(string? target) =>
        target?.Trim().StartsWith("net://", StringComparison.OrdinalIgnoreCase) == true;

    public static bool ValidNetwork(string target) =>
        IsNetwork(target) && target.Length is > 6 and <= 54 &&
        target[6..].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    public static bool IsUdp(string? target) =>
        target?.Trim().StartsWith("udp://", StringComparison.OrdinalIgnoreCase) == true;

    public static bool TryUdp(string? target, out IPEndPoint endpoint)
    {
        endpoint = null!;
        if (!IsUdp(target) || !IPEndPoint.TryParse(target!.Trim()[6..], out var parsed) ||
            parsed.Port == 0 || parsed.Address.IsIPv4MappedToIPv6 || parsed.Address.IsIPv6Multicast ||
            parsed.Address.Equals(IPAddress.Any) || parsed.Address.Equals(IPAddress.IPv6Any) ||
            (parsed.AddressFamily == AddressFamily.InterNetwork && parsed.Address.GetAddressBytes()[0] >= 224) ||
            !string.Equals(target.Trim(), $"udp://{parsed}", StringComparison.OrdinalIgnoreCase)) return false;
        endpoint = parsed;
        return true;
    }

    public static bool TryParseEndpoint(string? input, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(input))
            return false;

        input = input.Trim();

        if (input.StartsWith('['))
        {
            var end = input.IndexOf(']');
            if (end <= 1 || end + 2 >= input.Length || input[end + 1] != ':')
                return false;
            host = input[1..end].Trim();
            return !string.IsNullOrEmpty(host) &&
                   int.TryParse(input[(end + 2)..], out port) &&
                   port is > 0 and <= 65535;
        }

        var idx = input.LastIndexOf(':');
        if (idx <= 0 || idx == input.Length - 1)
            return false;

        host = input[..idx].Trim();
        return !string.IsNullOrEmpty(host) &&
               int.TryParse(input[(idx + 1)..], out port) &&
               port is > 0 and <= 65535;
    }

    public static string FormatEndpoint(string host, int port)
    {
        host = NormalizeHost(host);
        return host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
    }

    public static bool IsLoopback(string host)
    {
        host = NormalizeHost(host);
        if (host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("::1", StringComparison.OrdinalIgnoreCase))
            return true;

        return IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(NormalizeIp(ip));
    }

    public static bool NormalizedEquals(string endpointA, string endpointB)
    {
        if (!TryParseEndpoint(endpointA, out var hostA, out var portA) ||
            !TryParseEndpoint(endpointB, out var hostB, out var portB))
            return false;

        if (portA != portB)
            return false;

        if (IsLoopback(hostA) && IsLoopback(hostB))
            return true;

        if (IPAddress.TryParse(NormalizeHost(hostA), out var ipA) &&
            IPAddress.TryParse(NormalizeHost(hostB), out var ipB))
            return NormalizeIp(ipA).Equals(NormalizeIp(ipB));

        return string.Equals(NormalizeHost(hostA), NormalizeHost(hostB), StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsAllowed(string target, IEnumerable<string>? allowlist, bool allowWildcardStar)
    {
        if (IsNetwork(target))
            return ValidNetwork(target) && allowlist?.Any(rule =>
                string.Equals(rule?.Trim(), target, StringComparison.Ordinal)) == true;
        if (IsUdp(target))
            return TryUdp(target, out var ep) && allowlist?.Any(rule =>
                TryUdp(rule, out var allowed) && allowed.Equals(ep)) == true;
        if (!TryParseEndpoint(target, out var host, out var port))
            return false;
        return IsAllowed(host, port, allowlist, allowWildcardStar);
    }

    public static bool IsAllowed(string host, int port, IEnumerable<string>? allowlist, bool allowWildcardStar)
    {
        if (allowlist is null || port is <= 0 or > 65535 || string.IsNullOrWhiteSpace(host))
            return false;

        var normHost = NormalizeHost(host);
        var hostIsLoopback = IsLoopback(normHost);
        var hasTargetIp = IPAddress.TryParse(normHost, out var targetIpRaw);
        var targetIp = hasTargetIp ? NormalizeIp(targetIpRaw!) : null;

        foreach (var rawRule in allowlist)
        {
            if (string.IsNullOrWhiteSpace(rawRule))
                continue;

            var rule = rawRule.Trim();

            if (rule == "*")
            {
                if (allowWildcardStar)
                    return true;
                continue;
            }

            // ":3389" or "*:3389"
            if (rule.StartsWith(':') || rule.StartsWith("*:", StringComparison.Ordinal))
            {
                if (!allowWildcardStar)
                    continue;
                var portPart = rule.StartsWith(':') ? rule[1..] : rule[2..];
                if (int.TryParse(portPart, out var rulePort) && rulePort == port)
                    return true;
                continue;
            }

            if (!TryParseRule(rule, out var ruleHost, out var rulePortVal, out var portWildcard))
                continue;

            if (portWildcard && !allowWildcardStar)
                continue;
            if (!portWildcard && rulePortVal != port)
                continue;

            // CIDR rule: e.g. 192.168.10.0/24:3389
            if (ruleHost.Contains('/'))
            {
                if (targetIp is not null && TryMatchCidr(targetIp, ruleHost))
                    return true;
                continue;
            }

            if (ruleHost == "*")
            {
                if (allowWildcardStar)
                    return true;
                continue;
            }

            if (hostIsLoopback && IsLoopback(ruleHost))
                return true;

            if (targetIp is not null && IPAddress.TryParse(ruleHost, out var ruleIpRaw))
            {
                if (targetIp.Equals(NormalizeIp(ruleIpRaw)))
                    return true;
                continue;
            }

            if (string.Equals(normHost, ruleHost, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool TryParseRule(string rule, out string host, out int port, out bool portWildcard)
    {
        host = string.Empty;
        port = 0;
        portWildcard = false;

        string portStr;
        if (rule.StartsWith('['))
        {
            var end = rule.IndexOf(']');
            if (end <= 1 || end + 2 >= rule.Length || rule[end + 1] != ':')
                return false;
            host = NormalizeHost(rule[1..end]);
            portStr = rule[(end + 2)..];
        }
        else
        {
            var idx = rule.LastIndexOf(':');
            if (idx <= 0 || idx == rule.Length - 1)
                return false;
            host = NormalizeHost(rule[..idx]);
            portStr = rule[(idx + 1)..];
        }

        if (string.IsNullOrEmpty(host))
            return false;

        if (portStr == "*")
        {
            portWildcard = true;
            return true;
        }

        return int.TryParse(portStr, out port) && port is > 0 and <= 65535;
    }

    private static bool TryMatchCidr(IPAddress ip, string cidr)
    {
        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash == cidr.Length - 1)
            return false;

        if (!IPAddress.TryParse(cidr[..slash], out var netRaw))
            return false;

        var net = NormalizeIp(netRaw);
        ip = NormalizeIp(ip);

        if (net.AddressFamily != ip.AddressFamily)
            return false;

        var maxPrefix = net.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix < 0 || prefix > maxPrefix)
            return false;

        var netBytes = net.GetAddressBytes();
        var ipBytes = ip.GetAddressBytes();

        var fullBytes = prefix / 8;
        var remBits = prefix % 8;

        for (var i = 0; i < fullBytes; i++)
        {
            if (netBytes[i] != ipBytes[i])
                return false;
        }

        if (remBits > 0)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            if ((netBytes[fullBytes] & mask) != (ipBytes[fullBytes] & mask))
                return false;
        }

        return true;
    }

    private static string NormalizeHost(string host)
    {
        host = host.Trim();
        if (host.StartsWith('[') && host.EndsWith(']') && host.Length > 2)
            host = host[1..^1];
        return host;
    }

    private static IPAddress NormalizeIp(IPAddress ip)
        => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}

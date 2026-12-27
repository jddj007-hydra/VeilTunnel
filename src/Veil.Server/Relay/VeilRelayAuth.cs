using System.Security.Cryptography;
using System.Text;
using Veil.Core;

namespace Veil.Server.Relay;

internal static class VeilRelayAuth
{
    public readonly record struct AgentAuthResult(
        RelaySiteOptions? Site,
        byte FailStatus,
        string FailReason)
    {
        public bool Ok => Site is not null;
    }

    public readonly record struct ClientAuthResult(
        RelayUserOptions? User,
        RelaySiteOptions? Site,
        string NormalizedTarget,
        byte FailStatus,
        string FailReason)
    {
        public bool Ok => User is not null && Site is not null;
    }

    public static AgentAuthResult AuthenticateAgent(
        VeilRelayOptions opts,
        string siteId,
        ReadOnlySpan<byte> transcriptHash,
        string? proof)
    {
        if (string.IsNullOrWhiteSpace(siteId))
            return new(null, RelayProtocol.StatusBadRequest, "missing site id");

        var trimmedId = siteId.Trim();
        var site = opts.Sites.FirstOrDefault(s =>
            !string.IsNullOrWhiteSpace(s.Id) &&
            string.Equals(s.Id.Trim(), trimmedId, StringComparison.OrdinalIgnoreCase));

        if (site is null || !site.Enabled || string.IsNullOrWhiteSpace(site.Token))
            return new(null, RelayProtocol.StatusUnauthorized, "unauthorized site");

        if (!RelayProtocol.VerifyAgentProof(site.Token, trimmedId, transcriptHash, proof))
            return new(null, RelayProtocol.StatusUnauthorized, "invalid agent credentials");

        return new(site, RelayProtocol.StatusOk, string.Empty);
    }

    public static ClientAuthResult AuthenticateAndAuthorizeClient(
        VeilRelayOptions opts,
        string userName,
        string siteId,
        string target,
        ReadOnlySpan<byte> transcriptHash,
        string? proof,
        DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(siteId))
            return new(null, null, string.Empty, RelayProtocol.StatusBadRequest, "missing site id");

        var host = string.Empty;
        int port = 0;
        bool network = TargetMatcher.IsNetwork(target);
        if (network ? !TargetMatcher.ValidNetwork(target) :
            !TargetMatcher.TryParseEndpoint(target, out host, out port) ||
            (TargetMatcher.IsUdp(target) && !TargetMatcher.TryUdp(target, out _)))
            return new(null, null, string.Empty, RelayProtocol.StatusBadRequest, "invalid target");

        var trimmedUser = userName?.Trim() ?? string.Empty;
        var trimmedSite = siteId.Trim();
        var trimmedTarget = target.Trim();

        RelayUserOptions? matchedUser = null;
        if (!string.IsNullOrEmpty(trimmedUser))
        {
            var candidate = opts.Users.FirstOrDefault(u =>
                !string.IsNullOrWhiteSpace(u.Name) &&
                string.Equals(u.Name.Trim(), trimmedUser, StringComparison.OrdinalIgnoreCase));

            if (candidate is not null &&
                !string.IsNullOrWhiteSpace(candidate.Token) &&
                RelayProtocol.VerifyClientProof(
                    candidate.Token, trimmedUser, trimmedSite, trimmedTarget, transcriptHash, proof))
            {
                matchedUser = candidate;
            }
        }
        else
        {
            // Anonymous lookup: check every configured user in constant-count loop to avoid timing leaks.
            foreach (var candidate in opts.Users)
            {
                if (string.IsNullOrWhiteSpace(candidate.Token))
                    continue;
                if (RelayProtocol.VerifyClientProof(
                        candidate.Token, string.Empty, trimmedSite, trimmedTarget, transcriptHash, proof))
                {
                    matchedUser ??= candidate;
                }
            }
        }

        if (matchedUser is null)
            return new(null, null, string.Empty, RelayProtocol.StatusUnauthorized, "unauthorized (check user/token)");

        if (!matchedUser.Enabled)
            return new(null, null, string.Empty, RelayProtocol.StatusUnauthorized, "user is disabled");

        if (matchedUser.ExpiresAt is { } exp && now > exp)
            return new(null, null, string.Empty, RelayProtocol.StatusUnauthorized, "user token expired");

        if (!IsSiteAllowed(trimmedSite, matchedUser.AllowedSites))
            return new(null, null, string.Empty, RelayProtocol.StatusForbidden, $"site '{trimmedSite}' not allowed for user");

        var site = opts.Sites.FirstOrDefault(s =>
            !string.IsNullOrWhiteSpace(s.Id) &&
            string.Equals(s.Id.Trim(), trimmedSite, StringComparison.OrdinalIgnoreCase));

        if (site is null || !site.Enabled)
            return new(null, null, string.Empty, RelayProtocol.StatusForbidden, $"site '{trimmedSite}' is not available");

        if (!TargetMatcher.IsAllowed(trimmedTarget, matchedUser.AllowedTargets, allowWildcardStar: true))
            return new(null, null, string.Empty, RelayProtocol.StatusForbidden, $"target '{trimmedTarget}' not allowed for user");

        if ((network || site.AllowedTargets is { Count: > 0 }) &&
            !TargetMatcher.IsAllowed(trimmedTarget, site.AllowedTargets, allowWildcardStar: true))
            return new(null, null, string.Empty, RelayProtocol.StatusForbidden, $"target '{trimmedTarget}' not allowed for site");

        return new(matchedUser, site, network || TargetMatcher.IsUdp(trimmedTarget) ? trimmedTarget : TargetMatcher.FormatEndpoint(host, port), RelayProtocol.StatusOk, string.Empty);
    }

    public static bool IsSiteAllowed(string siteId, IEnumerable<string>? allowedSites)
    {
        if (allowedSites is null)
            return false;
        foreach (var raw in allowedSites)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;
            var s = raw.Trim();
            if (s == "*" || string.Equals(s, siteId, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static bool VerifyBearerToken(string? authHeader, string expectedToken)
    {
        if (string.IsNullOrWhiteSpace(expectedToken) || string.IsNullOrWhiteSpace(authHeader))
            return false;

        const string prefix = "Bearer ";
        if (!authHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return false;

        var provided = authHeader[prefix.Length..].Trim();
        var a = SHA256.HashData(Encoding.UTF8.GetBytes(provided));
        var b = SHA256.HashData(Encoding.UTF8.GetBytes(expectedToken));
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static string TokenFingerprint(string token)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(token ?? string.Empty));
        return Convert.ToHexString(hash.AsSpan(0, 8)).ToLowerInvariant();
    }
}

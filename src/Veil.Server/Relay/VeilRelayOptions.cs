using Veil.Core;

namespace Veil.Server.Relay;

/// <summary>
/// Configuration for Mode D (Reverse Relay) hosted on a public server.
/// Agents on NAT/intranet customer servers connect outbound to <see cref="Path"/>;
/// clients (operators / customers) connect to the same path and are paired with the
/// target site's agent after authentication and ACL checks.
/// </summary>
public sealed class VeilRelayOptions
{
    public NativeRelayOptions? Native { get; set; }
    public MeshHubOptions? Mesh { get; set; }

    public const string SectionName = "VeilRelay";

    /// <summary>WebSocket endpoint path shared by agents and clients. Default: /api/v1/stream</summary>
    public string Path { get; set; } = "/api/v1/stream";

    /// <summary>
    /// Optional status API path returning online sites and active session counts (no secrets).
    /// Disabled (404) when <see cref="AdminToken"/> is empty.
    /// </summary>
    public string AdminPath { get; set; } = "/admin/sites";

    /// <summary>
    /// Bearer token for <see cref="AdminPath"/>. Leave empty to disable the status endpoint.
    /// </summary>
    public string AdminToken { get; set; } = string.Empty;

    /// <summary>Max time allowed for the initial ECDH + auth handshake.</summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Max time to wait for the site agent to attach a data WebSocket after a Dial command.</summary>
    public TimeSpan DialTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Drop an agent control connection if no Ping/frame arrives within this window.</summary>
    public TimeSpan AgentIdleTimeout { get; set; } = TimeSpan.FromSeconds(75);

    /// <summary>Bidirectional idle timeout for spliced data tunnels. 0 = unlimited.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>Pooled buffer size per relay pump direction.</summary>
    public int BufferSize { get; set; } = 32 * 1024;

    /// <summary>Global maximum concurrent spliced data sessions. 0 = unlimited.</summary>
    public int MaxSessions { get; set; } = 256;

    /// <summary>
    /// When true and hosted via UseVeilRelay(), non-WebSocket HTTP requests to <see cref="Path"/>
    /// fall through to the next middleware instead of returning 400 Bad Request.
    /// Defaults to false for backward compatibility (automatically enabled in Veil.Relay when
    /// <see cref="FallbackUrl"/> is configured).
    /// </summary>
    public bool FallbackToNextMiddleware { get; set; }

    /// <summary>
    /// Whether standalone Veil.Relay exposes the unauthenticated /health endpoint.
    /// Set to false to reduce probing fingerprint when disguised behind a real site.
    /// </summary>
    public bool ExposeHealthEndpoint { get; set; } = true;

    /// <summary>
    /// Optional upstream HTTP/HTTPS base URL (e.g. http://127.0.0.1:8080/) to which standalone
    /// Veil.Relay transparently forwards non-tunnel HTTP requests.
    /// </summary>
    public string? FallbackUrl { get; set; }

    /// <summary>
    /// Preferred v2 handshake/frame padding mode ("none", "random", or "bucket") for relay control channels.
    /// v1 clients and agents continue to work unpadded.
    /// </summary>
    public string Padding { get; set; } = "none";

    /// <summary>
    /// Expected Content-Type media type for HTTP/2 and HTTP/3 full-duplex tunnel POST streams.
    /// </summary>
    public string StreamContentType { get; set; } = TrafficProfile.DefaultContentType;

    /// <summary>Registered customer/remote sites that agents may authenticate as.</summary>
    public List<RelaySiteOptions> Sites { get; set; } = [];

    /// <summary>Authorized client principals (admins, ops, empowered customers).</summary>
    public List<RelayUserOptions> Users { get; set; } = [];
}

public sealed class RelaySiteOptions
{
    /// <summary>Optional public key observed on the hub Mesh interface.</summary>
    public string WgPublicKey { get; set; } = string.Empty;

    /// <summary>Unique site identifier (e.g. "zhihui-01").</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Optional human-friendly display name for status output.</summary>
    public string? DisplayName { get; set; }

    /// <summary>Secret token shared with the site's Veil.Agent (never sent on HTTP).</summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>Set false to immediately disconnect and reject this site without deleting config.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Optional relay-side target restriction for this site (null/empty = delegate to
    /// user ACL and agent's own local allowlist).
    /// </summary>
    public List<string>? AllowedTargets { get; set; }

    /// <summary>Max concurrent data sessions to this site. 0 = unlimited.</summary>
    public int MaxSessions { get; set; } = 32;
}

public sealed class RelayUserOptions
{
    /// <summary>Unique principal name (e.g. "admin", "ops-zhang", "customer-zhihui").</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Secret token given to this user's veil client (never sent on HTTP).</summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>Set false to revoke immediately (hot-reload cancels active sessions too).</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Optional expiration timestamp (UTC/offset). Expired tokens are rejected and evicted.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Site IDs this user may access, or ["*"] for all sites.</summary>
    public List<string> AllowedSites { get; set; } = [];

    /// <summary>
    /// Targets this user may reach, e.g. ["127.0.0.1:3389"] for customer RDP-only,
    /// ["127.0.0.1:3389", "127.0.0.1:22"] for ops, or ["*"] for admins.
    /// </summary>
    public List<string> AllowedTargets { get; set; } = [];

    /// <summary>Max concurrent data sessions for this user. 0 = unlimited.</summary>
    public int MaxSessions { get; set; } = 16;
}

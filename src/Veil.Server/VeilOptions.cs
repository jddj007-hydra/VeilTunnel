namespace Veil.Server;

/// <summary>
/// Configuration for the embedded WebSocket TCP tunnel endpoint.
/// Keep path / header names bland so the endpoint blends into a normal API surface.
/// </summary>
public sealed class VeilOptions
{
    public const string SectionName = "Veil";

    /// <summary>
    /// HTTP path that accepts the WebSocket upgrade. Example: /api/v1/stream
    /// </summary>
    public string Path { get; set; } = "/api/v1/stream";

    /// <summary>
    /// Shared secret. Empty disables auth (not recommended outside local dev).
    /// </summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>
    /// Header used to carry the token. Query string key can mirror this name.
    /// Default looks like a generic API key header rather than a tunnel marker.
    /// </summary>
    public string TokenHeaderName { get; set; } = "X-Api-Key";

    /// <summary>
    /// When true, also accept token via ?{TokenHeaderName}=... or ?token=...
    /// Useful behind reverse proxies that strip custom headers on upgrade.
    /// </summary>
    public bool AllowTokenInQuery { get; set; } = true;

    /// <summary>
    /// Allowed remote TCP targets on the server host.
    /// Default is loopback SSH only — never open arbitrary port forwarding.
    /// Entries are "host:port", host compared case-insensitively.
    /// </summary>
    public List<string> AllowedTargets { get; set; } = ["127.0.0.1:22", "localhost:22", "[::1]:22"];

    /// <summary>
    /// Max time to wait for the TCP connect to the remote target.
    /// </summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Idle read timeout on either side of the relay. 0 = no idle timeout.
    /// </summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>
    /// Buffer size for each relay direction.
    /// </summary>
    public int BufferSize { get; set; } = 16 * 1024;

    /// <summary>
    /// Max concurrent active tunnel sessions. 0 = unlimited.
    /// </summary>
    public int MaxSessions { get; set; } = 64;
}

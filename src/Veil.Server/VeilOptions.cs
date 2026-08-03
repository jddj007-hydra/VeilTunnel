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
    /// Shared secret mixed into the E2E session KDF.
    /// Without the correct token, peers cannot decrypt open/status/data frames.
    /// Empty disables the KDF binder (not recommended outside local dev).
    /// </summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>
    /// When true, also require the token on the HTTP upgrade (Header / Bearer / optional Query).
    /// Default is <c>false</c>: the upgrade request stays free of secrets so reverse-proxy
    /// and WAF access logs never see the key. Auth is enforced by E2E crypto instead.
    /// </summary>
    public bool RequireHttpToken { get; set; } = false;

    /// <summary>
    /// Header used when <see cref="RequireHttpToken"/> is enabled.
    /// Default looks like a generic API key header rather than a tunnel marker.
    /// </summary>
    public string TokenHeaderName { get; set; } = "X-Api-Key";

    /// <summary>
    /// When <see cref="RequireHttpToken"/> is enabled, also accept token via
    /// ?{TokenHeaderName}=... / ?token=... / ?access_token=...
    /// Prefer leaving this <c>false</c> — query strings land in access logs.
    /// </summary>
    public bool AllowTokenInQuery { get; set; } = false;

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

using Veil.Core;

namespace Veil.Server;

/// <summary>
/// Configuration for the embedded WebSocket TCP tunnel endpoint.
/// Keep path bland so the endpoint blends into a normal API surface.
/// Authentication is E2E only: <see cref="Token"/> is mixed into the session KDF
/// and never travels on the HTTP upgrade.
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
    /// Never sent on the HTTP upgrade (no header / query / bearer).
    /// Empty disables the KDF binder (not recommended outside local dev).
    /// </summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>
    /// Allowed remote TCP targets on the server host.
    /// Defaults to loopback SSH when the configuration omits this key.
    /// An explicitly empty list permits no targets.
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

    /// <summary>
    /// When true and hosted via UseVeil(), non-WebSocket HTTP requests to <see cref="Path"/>
    /// fall through to the next middleware (e.g. a real website or reverse proxy) instead of
    /// returning 400 Bad Request. When hosted via MapVeil() without a downstream pipeline,
    /// returns 404 Not Found. Defaults to false for backward compatibility.
    /// </summary>
    public bool FallbackToNextMiddleware { get; set; }

    /// <summary>
    /// Preferred v2 handshake/frame padding mode ("none", "random", or "bucket").
    /// v1 clients continue to work unpadded.
    /// </summary>
    public string Padding { get; set; } = "none";

    /// <summary>
    /// Expected Content-Type media type for HTTP/2 and HTTP/3 full-duplex tunnel POST streams.
    /// </summary>
    public string StreamContentType { get; set; } = TrafficProfile.DefaultContentType;

    /// <summary>
    /// Optional VeilNet L3 private IPv4 tunnel config for direct Mode C net:// targets.
    /// </summary>
    public Veil.Server.Core.VeilNetOptions? VeilNet { get; set; }

    /// <summary>
    /// Optional multi-peer VeilNet configs mapped by exact net:// target names.
    /// </summary>
    public List<DirectNetworkPeer> NetworkPeers { get; set; } = [];

    /// <summary>
    /// Test hook for injecting an in-memory packet device without root/TUN privileges.
    /// </summary>
    internal Func<Veil.Server.Core.VeilNetPlan, CancellationToken, Task<Veil.Server.Core.IPacketDevice>>? DeviceFactory { get; set; }
}

public sealed class DirectNetworkPeer
{
    public string Target { get; set; } = string.Empty;
    public Veil.Server.Core.VeilNetOptions? VeilNet { get; set; }
}

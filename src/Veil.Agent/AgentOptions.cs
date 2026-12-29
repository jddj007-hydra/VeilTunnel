namespace Veil.Agent;

/// <summary>
/// Configuration for Veil.Agent (Mode D customer-side reverse agent).
/// Runs as an independent Windows Service or Linux systemd service so restarting
/// business applications never drops the remote operations tunnel.
/// </summary>
public sealed class AgentOptions
{
    /// <summary>Optional local address for per-session QUIC listeners. Disabled by default.</summary>
    public string? QuicListenAddress { get; set; }
    public bool QuicIpv6 { get; set; }
    public string[] QuicListenAddresses { get; set; } = [];
    public string? QuicStun { get; set; }

    public Veil.Core.VeilNetOptions? VeilNet { get; set; }

    public NetworkPeer[] NetworkPeers { get; set; } = [];

    internal void CheckNetworks()
    {
        if (NetworkPeers.Length == 0) return;
        if (VeilNet != null || Insecure || NetworkPeers.Length > 32)
            throw new ArgumentException("NetworkPeers requires verified transport and replaces VeilNet");
        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.Ordinal) { E2eToken, ResolveToken() };
        foreach (var peer in NetworkPeers)
        {
            if (!Veil.Core.TargetMatcher.ValidNetwork(peer.Target) || !targets.Add(peer.Target) ||
                !EffectiveAllowedTargets.Contains(peer.Target) || string.IsNullOrWhiteSpace(peer.E2eToken) ||
                !keys.Add(peer.E2eToken) || peer.VeilNet == null)
                throw new ArgumentException("Each network peer needs an allowed unique target, key and plan");
        }
        if (EffectiveAllowedTargets.Where(Veil.Core.TargetMatcher.IsNetwork)
            .Any(t => !NetworkPeers.Any(p => p.Target == t)))
            throw new ArgumentException("Unbound network target");
        Veil.Core.VeilNetPlan.ValidateGroup(NetworkPeers.Select(p => p.VeilNet!));
    }

    public MeshOptions? Mesh { get; set; }

    public const string SectionName = "VeilAgent";

    /// <summary>Set false to pause outbound connection without uninstalling the service.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Relay endpoint, e.g. wss://relay.example.com/api/v1/stream or tls://relay.example.com:8445.</summary>
    public string[] AdditionalRelays { get; set; } = [];
    public string RelayUrl { get; set; } = string.Empty;

    /// <summary>Site ID registered on Veil.Relay (e.g. "site-01").</summary>
    public string SiteId { get; set; } = string.Empty;

    /// <summary>Site secret token shared with Veil.Relay (never sent on HTTP).</summary>
    public string Token { get; set; } = string.Empty;

    /// <summary>Optional path to a file containing the site token (used when Token is empty).</summary>
    public string TokenFile { get; set; } = string.Empty;

    /// <summary>
    /// Optional extra Zero-Trust E2E secret shared directly between Agent and Client.
    /// Leave empty for standard Relay-authorized ephemeral ECDH E2E encryption.
    /// </summary>
    public string E2eToken { get; set; } = string.Empty;

    public static readonly IReadOnlyList<string> DefaultAllowedTargets =
    [
        "127.0.0.1:3389",
        "127.0.0.1:22"
    ];

    /// <summary>
    /// Local or LAN TCP targets this agent is allowed to dial.
    /// Null falls back to <see cref="DefaultAllowedTargets"/> (loopback RDP + SSH).
    /// Wildcards ("*", "*:port") are deliberately refused on the agent side.
    /// Supports exact "host:port" and "CIDR:port" (e.g. "192.168.10.0/24:3389").
    /// </summary>
    public List<string>? AllowedTargets { get; set; }

    public IReadOnlyList<string> EffectiveAllowedTargets =>
        AllowedTargets is null ? DefaultAllowedTargets : AllowedTargets;

    /// <summary>Optional hostname reported to Relay status view (defaults to MachineName).</summary>
    public string Hostname { get; set; } = string.Empty;

    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);
    public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromSeconds(20);
    public TimeSpan HeartbeatTimeout { get; set; } = TimeSpan.FromSeconds(15);
    /// <summary>Optional random jitter percentage (0..50) applied to heartbeat intervals.</summary>
    public int HeartbeatJitterPercent { get; set; }
    public string Padding { get; set; } = "none";
    public string StreamContentType { get; set; } = Veil.Core.TrafficProfile.DefaultContentType;
    public Dictionary<string, string> CustomHeaders { get; set; } = new();
    public TimeSpan ReconnectInitialDelay { get; set; } = TimeSpan.FromSeconds(2);
    public TimeSpan ReconnectMaxDelay { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);
    public int BufferSize { get; set; } = 32 * 1024;
    public int MaxSessions { get; set; } = 32;

    /// <summary>Skip TLS certificate validation (development only).</summary>
    public bool Insecure { get; set; }

    public string ResolveToken()
    {
        if (!string.IsNullOrWhiteSpace(Token))
            return Token.Trim();

        if (!string.IsNullOrWhiteSpace(TokenFile))
        {
            var path = Path.IsPathRooted(TokenFile)
                ? TokenFile
                : Path.GetFullPath(TokenFile, AppContext.BaseDirectory);
            if (File.Exists(path))
                return File.ReadAllText(path).Trim();
        }

        return string.Empty;
    }
}

public sealed class NetworkPeer
{
    public string Target { get; set; } = "";
    public string E2eToken { get; set; } = "";
    public Veil.Core.VeilNetOptions? VeilNet { get; set; }
}

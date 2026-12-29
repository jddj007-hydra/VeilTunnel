namespace Veil.Client;

internal sealed class ClientOptions
{
    public string[] AdditionalRelays { get; init; } = [];
    public required Uri Server { get; init; }

    /// <summary>
    /// Shared secret.
    /// - Direct mode (Site is empty): mixed into E2E session KDF only — never sent on HTTP.
    /// - Relay mode (Site is set): user token proving identity to Veil.Relay via transcript-bound HMAC
    ///   inside an ephemeral ECDH channel — never sent on HTTP or in plaintext.
    /// </summary>
    public string Token { get; init; } = string.Empty;

    /// <summary>Target site ID on Veil.Relay (Mode D). Empty = Direct mode (A/B/C).</summary>
    public string? Site { get; init; }

    /// <summary>Optional principal name for Veil.Relay (Mode D).</summary>
    public string? User { get; init; }

    /// <summary>Optional extra Zero-Trust E2E secret shared directly with Veil.Agent (Mode D).</summary>
    public string E2eToken { get; init; } = string.Empty;

    public RouteMode Mode { get; init; }
    public Core.VeilNetOptions? VeilNet { get; init; }
    public bool QuicIpv6 { get; init; }
    public int ProbeIntervalSeconds { get; init; }
    public string[] QuicAddresses { get; init; } = [];
    public string? QuicAddress { get; init; }
    public string? QuicStun { get; init; }
    public string? QuicStunCompare { get; init; }

    public bool IsRelayMode => !string.IsNullOrWhiteSpace(Site);

    public required string Local { get; init; }          // host:port or :port / port
    public required string Remote { get; init; }         // host:port on target server
    public bool Reconnect { get; init; } = true;
    public TimeSpan ReconnectDelay { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public int BufferSize { get; init; } = 16 * 1024;
    public bool Insecure { get; init; }                  // skip TLS cert validation (dev only)
    public Core.PaddingMode Padding { get; init; } = Core.PaddingMode.None;
    public string StreamContentType { get; init; } = Core.TrafficProfile.DefaultContentType;
    public Dictionary<string, string>? CustomHeaders { get; init; }
    internal Func<Core.VeilNetPlan, CancellationToken, Task<Core.IPacketDevice>>? DeviceFactory { get; init; }
    public LogLevel LogLevel { get; init; } = LogLevel.Info;
    public string? Node { get; init; }
}

internal enum LogLevel
{
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3
}

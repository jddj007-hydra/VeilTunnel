namespace Veil.Client;

internal sealed class ClientOptions
{
    public required Uri Server { get; init; }

    /// <summary>
    /// Shared secret mixed into E2E session KDF (and optional HTTP upgrade).
    /// </summary>
    public string Token { get; init; } = string.Empty;

    /// <summary>
    /// When true, also send token on the HTTP upgrade (legacy / dual-gate).
    /// Default false — token never appears in headers, query, or proxy logs.
    /// </summary>
    public bool SendHttpToken { get; init; }

    public string TokenHeader { get; init; } = "X-Api-Key";
    public bool TokenInQuery { get; init; }

    public required string Local { get; init; }          // host:port or :port / port
    public required string Remote { get; init; }         // host:port on server
    public bool Reconnect { get; init; } = true;
    public TimeSpan ReconnectDelay { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public int BufferSize { get; init; } = 16 * 1024;
    public bool Insecure { get; init; }                  // skip TLS cert validation (dev only)
    public LogLevel LogLevel { get; init; } = LogLevel.Info;
}

internal enum LogLevel
{
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3
}

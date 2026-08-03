using Veil.Client;

return await App.RunAsync(args).ConfigureAwait(false);

internal static class App
{
    private static readonly CancellationTokenSource Shutdown = new();

    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || HasFlag(args, "-h", "--help", "help"))
        {
            PrintHelp();
            return HasFlag(args, "-h", "--help", "help") ? 0 : 1;
        }

        // Allow both `veil client ...` and `veil ...`
        var a = args;
        if (a.Length > 0 && a[0].Equals("client", StringComparison.OrdinalIgnoreCase))
            a = a[1..];

        try
        {
            var opt = Parse(a);
            var log = new Log(opt.LogLevel);

            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                log.Info("shutting down…");
                Shutdown.Cancel();
            };

            var client = new TunnelClient(opt, log);
            await client.RunAsync(Shutdown.Token).ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
    }

    private static ClientOptions Parse(string[] args)
    {
        string? server = null;
        string token = "";
        string? local = null;
        string remote = "127.0.0.1:22";
        bool reconnect = true;
        double reconnectSec = 3;
        double connectTimeoutSec = 15;
        int bufferSize = 16 * 1024;
        bool insecure = false;
        var level = LogLevel.Info;

        for (var i = 0; i < args.Length; i++)
        {
            var key = args[i];
            string Next()
            {
                if (i + 1 >= args.Length) throw new ArgumentException($"Missing value for {key}");
                return args[++i];
            }

            switch (key)
            {
                case "--server":
                case "-s":
                    server = Next();
                    break;
                case "--token":
                case "-t":
                    token = Next();
                    break;
                case "--local":
                case "-l":
                    local = Next();
                    break;
                case "--remote":
                case "-r":
                    remote = Next();
                    break;
                case "--reconnect":
                    reconnect = ParseBool(Next(), true);
                    break;
                case "--no-reconnect":
                    reconnect = false;
                    break;
                case "--reconnect-delay":
                    reconnectSec = double.Parse(Next());
                    break;
                case "--connect-timeout":
                    connectTimeoutSec = double.Parse(Next());
                    break;
                case "--buffer":
                    bufferSize = int.Parse(Next());
                    break;
                case "--insecure":
                case "-k":
                    insecure = true;
                    break;
                case "--verbose":
                case "-v":
                    level = LogLevel.Debug;
                    break;
                case "--quiet":
                case "-q":
                    level = LogLevel.Warn;
                    break;
                // Removed: --http-token / --token-header / --token-in-query
                // Token is E2E-only and must never appear on the HTTP upgrade.
                case "--http-token":
                case "--token-header":
                case "--token-in-query":
                    throw new ArgumentException(
                        $"{key} was removed — token is never sent on HTTP (E2E KDF only). Use --token.");
                default:
                    throw new ArgumentException($"Unknown argument: {key}");
            }
        }

        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("--server is required");
        if (string.IsNullOrWhiteSpace(local))
            throw new ArgumentException("--local is required");
        if (string.IsNullOrWhiteSpace(remote))
            throw new ArgumentException("--remote is required");
        if (string.IsNullOrWhiteSpace(token))
            throw new ArgumentException("--token is required (bound into E2E session keys; never sent on HTTP)");

        if (!Uri.TryCreate(server, UriKind.Absolute, out var uri) ||
            (uri.Scheme != "ws" && uri.Scheme != "wss"))
        {
            throw new ArgumentException("--server must be a ws:// or wss:// URL");
        }

        return new ClientOptions
        {
            Server = uri,
            Token = token,
            Local = local!,
            Remote = remote,
            Reconnect = reconnect,
            ReconnectDelay = TimeSpan.FromSeconds(reconnectSec),
            ConnectTimeout = TimeSpan.FromSeconds(connectTimeoutSec),
            BufferSize = bufferSize,
            Insecure = insecure,
            LogLevel = level
        };
    }

    private static bool ParseBool(string v, bool defaultValue) => v.ToLowerInvariant() switch
    {
        "1" or "true" or "yes" or "on" => true,
        "0" or "false" or "no" or "off" => false,
        _ => defaultValue
    };

    private static bool HasFlag(string[] args, params string[] flags)
        => args.Any(a => flags.Contains(a, StringComparer.OrdinalIgnoreCase));

    private static void PrintHelp()
    {
        Console.WriteLine(
"""
Veil — lightweight WebSocket TCP tunnel client

Usage:
  veil client --server wss://example.com/api/v1/stream --token SECRET --local 2222 --remote 127.0.0.1:22
  veil --server ws://127.0.0.1:5080/api/v1/stream --token SECRET --local 2222

Options:
  --server, -s URL          WebSocket endpoint (ws:// or wss://)          [required]
  --token, -t VALUE         Shared secret (E2E KDF only — never on HTTP)  [required]
  --local, -l HOST:PORT     Local listen address (port-only => 127.0.0.1) [required]
  --remote, -r HOST:PORT    Target on the server host                     [default: 127.0.0.1:22]
  --reconnect BOOL          Retry WS connect if handshake fails           [default: true]
  --no-reconnect            Disable reconnect
  --reconnect-delay SEC     Delay between reconnect attempts              [default: 3]
  --connect-timeout SEC     WS connect timeout                            [default: 15]
  --buffer BYTES            Relay buffer size                             [default: 16384]
  --insecure, -k            Skip TLS certificate validation (dev only)
  --verbose, -v             Debug logging
  --quiet, -q               Warnings and errors only
  --help, -h                Show this help

Auth model:
  Token is mixed into the E2E session key derivation only.
  The HTTP WebSocket upgrade carries no secret (no header / query / bearer).

Example (SSH via tunnel):
  veil client -s wss://api.example.com/api/v1/stream -t $VEIL_TOKEN -l 2222 -r 127.0.0.1:22
  ssh -p 2222 user@127.0.0.1
""");
    }
}

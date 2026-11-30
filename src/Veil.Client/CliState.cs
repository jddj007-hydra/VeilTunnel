namespace Veil.Client;

internal sealed class CliState
{
    public bool Help { get; set; }
    public bool Force { get; set; }
    public bool Daemon { get; set; }
    public bool Linger { get; set; }
    public bool Json { get; set; }
    public bool NoProbe { get; set; }
    public bool KeepOpen { get; set; }
    public string? PidFile { get; set; }
    public string? LogFile { get; set; }
    public string? ConfigPath { get; set; }
    public string? Node { get; set; }
    public string? Server { get; set; }
    public string? Site { get; set; }
    public string? User { get; set; }
    public string? Token { get; set; }
    public string? E2eToken { get; set; }
    public string? Local { get; set; }
    public string? Remote { get; set; }
    public bool? Reconnect { get; set; }
    public double? ReconnectDelay { get; set; }
    public double? ConnectTimeout { get; set; }
    public int? BufferSize { get; set; }
    public bool? Insecure { get; set; }
    public LogLevel? LogLevel { get; set; }
    public List<string> Positionals { get; } = [];

    public static CliState Parse(string[] args)
    {
        var s = new CliState();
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
                case "-h":
                case "--help":
                    s.Help = true;
                    break;
                case "-f":
                case "--force":
                    s.Force = true;
                    break;
                case "-d":
                case "--daemon":
                    s.Daemon = true;
                    break;
                case "--linger":
                    s.Linger = true;
                    break;
                case "--json":
                    s.Json = true;
                    break;
                case "--no-probe":
                    s.NoProbe = true;
                    break;
                case "--keep-open":
                    s.KeepOpen = true;
                    break;
                case "--pid-file":
                    s.PidFile = Next();
                    break;
                case "--log-file":
                    s.LogFile = Next();
                    break;
                case "--config":
                case "-c":
                    s.ConfigPath = Next();
                    break;
                case "--node":
                case "-n":
                    s.Node = Next();
                    break;
                case "--server":
                case "-s":
                    s.Server = Next();
                    break;
                case "--site":
                    s.Site = Next();
                    break;
                case "--user":
                case "-u":
                    s.User = Next();
                    break;
                case "--token":
                case "-t":
                    s.Token = Next();
                    break;
                case "--e2e-token":
                    s.E2eToken = Next();
                    break;
                case "--local":
                case "-l":
                    s.Local = Next();
                    break;
                case "--remote":
                case "-r":
                    s.Remote = Next();
                    break;
                case "--reconnect":
                    s.Reconnect = ParseBool(Next(), true);
                    break;
                case "--no-reconnect":
                    s.Reconnect = false;
                    break;
                case "--reconnect-delay":
                    s.ReconnectDelay = double.Parse(Next());
                    break;
                case "--connect-timeout":
                    s.ConnectTimeout = double.Parse(Next());
                    break;
                case "--buffer":
                    s.BufferSize = int.Parse(Next());
                    break;
                case "--insecure":
                case "-k":
                    s.Insecure = true;
                    break;
                case "--verbose":
                case "-v":
                    s.LogLevel = Veil.Client.LogLevel.Debug;
                    break;
                case "--quiet":
                case "-q":
                    s.LogLevel = Veil.Client.LogLevel.Warn;
                    break;
                case "--http-token":
                case "--token-header":
                case "--token-in-query":
                    throw new ArgumentException(
                        $"{key} was removed — token is never sent on HTTP (E2E KDF only). Use --token.");
                default:
                    if (key.StartsWith('-'))
                        throw new ArgumentException($"Unknown argument: {key}");
                    s.Positionals.Add(key);
                    break;
            }
        }

        return s;
    }

    private static bool ParseBool(string v, bool defaultValue) => v.ToLowerInvariant() switch
    {
        "1" or "true" or "yes" or "on" => true,
        "0" or "false" or "no" or "off" => false,
        _ => defaultValue
    };
}

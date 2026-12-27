using Veil.Client;
using Veil.Client.Core;

return await App.RunAsync(args).ConfigureAwait(false);

internal static class App
{
    private static VeilNetOptions[] ReadNetworkPlans(string file) =>
        ConfigStore.Load(file).SelectForUp([])
            .Where(n => n.VeilNet != null || TargetMatcher.IsNetwork(n.Remote))
            .Select(node =>
            {
                var opt = ConfigStore.ToOptions(node, new CliState());
                _ = new TunnelClient(opt, new Log(LogLevel.Error));
                GatewayCheck.CheckSettings(opt.Server, opt.AdditionalRelays, opt.QuicStun, opt.Token, opt.E2eToken);
                return opt.VeilNet ?? throw new ArgumentException();
            }).ToArray();

    public static async Task<int> RunAsync(string[] args)
    {
        // Allow both `veil client ...` and `veil ...`
        if (args.Length > 0 && args[0].Equals("client", StringComparison.OrdinalIgnoreCase))
            args = args[1..];

        if (GatewayCheck.TryRun(args, ReadNetworkPlans) is int diagnostic) return diagnostic;
        ServiceManager.ApplyIoRedirect();
        ServiceManager.RegisterShutdownSignals();
        var asConfigCmd = InvokedAs("veil_c");

        try
        {
            var cli = CliState.Parse(args);
            var verb = cli.Positionals.Count > 0 ? cli.Positionals[0] : null;

            if (cli.Help || EqualsCmd(verb, "help"))
            {
                PrintHelp();
                return 0;
            }

            if (EqualsCmd(verb, "list") || EqualsCmd(verb, "ls") || EqualsCmd(verb, "nodes"))
                return CmdList(cli);

            if (EqualsCmd(verb, "init"))
                return CmdInit(cli);

            if (EqualsCmd(verb, "service") || EqualsCmd(verb, "svc"))
                return ServiceManager.Run(cli);

            if (EqualsCmd(verb, "up"))
            {
                var cfg = LoadConfig(cli, required: true)!;
                return await UpRunner.RunAsync(cli, cfg).ConfigureAwait(false);
            }

            if (EqualsCmd(verb, "down"))
                return ServiceManager.Down(cli);

            if (EqualsCmd(verb, "status"))
            {
                var cfg = LoadConfig(cli, required: true)!;
                return StatusCommand.Run(cli, cfg);
            }

            if (EqualsCmd(verb, "rdp"))
            {
                if (cli.Node is null && cli.Positionals.Count > 1)
                    cli.Node = cli.Positionals[1];
                var cfg = cli.Server is null || cli.Node is not null || !string.IsNullOrWhiteSpace(cli.ConfigPath)
                    ? LoadConfig(cli, required: cli.Server is null)
                    : null;
                return await RdpCommand.RunAsync(cli, cfg).ConfigureAwait(false);
            }

            if (EqualsCmd(verb, "start"))
            {
                if (cli.Node is null && cli.Positionals.Count > 1)
                    cli.Node = cli.Positionals[1];
                return await StartAsync(cli, requireConfig: cli.Server is null).ConfigureAwait(false);
            }

            if (verb is not null)
                cli.Node ??= verb;

            // --server => flag mode. Otherwise prefer config (veil_c / node name / existing file).
            if (cli.Server is not null && cli.Node is null && !asConfigCmd)
                return await StartAsync(cli, requireConfig: false).ConfigureAwait(false);

            if (asConfigCmd || cli.Node is not null || HasConfig(cli))
                return await StartAsync(cli, requireConfig: cli.Server is null).ConfigureAwait(false);

            PrintHelp();
            return 1;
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

    private static int CmdInit(CliState cli)
    {
        var path = string.IsNullOrWhiteSpace(cli.ConfigPath)
            ? ConfigStore.DefaultPath()
            : cli.ConfigPath;
        var written = ConfigStore.WriteExample(path, cli.Force);
        Console.WriteLine($"wrote {written}");
        Console.WriteLine("edit the file, then:  veil_c");
        Console.WriteLine("list nodes:           veil_c list");
        return 0;
    }

    private static int CmdList(CliState cli)
    {
        var cfg = LoadConfig(cli, required: true);
        if (cfg is null)
            return 2;

        Console.WriteLine($"Config:  {cfg.Path}");
        Console.WriteLine($"Default: {cfg.DefaultNode ?? (cfg.Nodes.Count == 1 ? cfg.Nodes.Keys.First() : "(not set)")}");
        Console.WriteLine();

        if (cfg.Nodes.Count == 0)
        {
            Console.WriteLine("  (no nodes)");
            return 0;
        }

        var nameW = Math.Max(4, cfg.Nodes.Keys.Max(n => n.Length));
        var localW = Math.Max(5, cfg.Nodes.Values.Max(n => (n.Local ?? "-").Length));
        var remoteW = Math.Max(6, cfg.Nodes.Values.Max(n => FormatTarget(n).Length));

        foreach (var node in cfg.Ordered)
        {
            var star = IsDefault(cfg, node.Name) ? '*' : ' ';
            var note = node.Enabled ? "" : "  (disabled)";
            var tokenSrc = ConfigStore.DescribeTokenSource(node);
            if (tokenSrc is "none" or "file (missing)")
                note += $"  [token: {tokenSrc}]";
            Console.WriteLine(
                $"  {star} {node.Name.PadRight(nameW)}  {(node.Local ?? "-").PadRight(localW)} → {FormatTarget(node).PadRight(remoteW)}  {node.Server ?? "-"}{note}");
        }

        Console.WriteLine();
        Console.WriteLine("start all enabled nodes: veil_c up      status: veil_c status      RDP: veil_c rdp [name]");
        return 0;
    }

    private static string FormatTarget(NodeConfig node)
    {
        var remote = node.Remote ?? "127.0.0.1:22";
        return string.IsNullOrWhiteSpace(node.Site) ? remote : $"[{node.Site}] {remote}";
    }

    private static async Task<int> StartAsync(CliState cli, bool requireConfig)
    {
        ClientConfig? cfg = null;
        NodeConfig? node = null;

        if (requireConfig || cli.Node is not null || !string.IsNullOrWhiteSpace(cli.ConfigPath))
        {
            cfg = LoadConfig(cli, required: requireConfig);
            if (requireConfig && cfg is null)
                return 2;
            if (cfg is not null)
                node = cfg.Resolve(cli.Node);
        }

        if (cli.Daemon)
            return ServiceManager.SpawnDaemon(cli);

        var opt = ConfigStore.ToOptions(node, cli);
        var log = new Log(opt.LogLevel);
        ServiceManager.WriteOwnPid(cli.PidFile);

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            log.Info("shutting down…");
            AppShutdown.Request();
        };

        var client = new TunnelClient(opt, log);
        await client.RunAsync(AppShutdown.Token).ConfigureAwait(false);
        return 0;
    }

    private static bool HasConfig(CliState cli)
    {
        var path = ConfigStore.FindExisting(cli.ConfigPath);
        return path is not null && File.Exists(path);
    }

    private static ClientConfig? LoadConfig(CliState cli, bool required)
    {
        var path = ConfigStore.FindExisting(cli.ConfigPath);
        if (path is null)
        {
            if (!required)
                return null;
            var expected = string.IsNullOrWhiteSpace(cli.ConfigPath)
                ? ConfigStore.DefaultPath()
                : ConfigStore.ExpandHome(cli.ConfigPath);
            throw new ArgumentException(
                $"No config at {expected}. Create one with: veil_c init");
        }

        if (!File.Exists(path))
            throw new ArgumentException($"Config not found: {path}");

        return ConfigStore.Load(path);
    }

    private static bool IsDefault(ClientConfig cfg, string name)
    {
        if (!string.IsNullOrWhiteSpace(cfg.DefaultNode))
            return cfg.DefaultNode.Equals(name, StringComparison.OrdinalIgnoreCase);
        return cfg.Nodes.Count == 1;
    }

    private static bool EqualsCmd(string? value, string cmd)
        => value is not null && value.Equals(cmd, StringComparison.OrdinalIgnoreCase);

    private static bool InvokedAs(string name)
    {
        static string FileName(string? p) =>
            string.IsNullOrEmpty(p) ? "" : Path.GetFileNameWithoutExtension(p);

        var argv0 = Environment.GetCommandLineArgs().FirstOrDefault();
        if (FileName(argv0).Equals(name, StringComparison.OrdinalIgnoreCase))
            return true;
        return FileName(Environment.ProcessPath).Equals(name, StringComparison.OrdinalIgnoreCase);
    }

    private static void PrintHelp()
    {
        Console.WriteLine(
"""
Veil — TCP and UDP tunnel client

Config mode (recommended):
  veil_c up                   start every enabled node in one process (foreground)
  veil_c up -d                same, detached (log/pid under the state dir)
  veil_c up home office       only these nodes (ignores "enabled")
                              up takes -k/--connect-timeout/--reconnect-delay/--no-reconnect/--buffer;
                              --server/--token/--local/--remote are single-node only
  veil_c down                 stop the detached "up" process
  veil_c status [name]        per-node state (--json for scripts)
  veil_c list                 list nodes
  veil net-check --config PATH    validate enabled network nodes and dependencies
  veil net-status --config PATH   also inspect interface addresses
  veil_c init                 write example config
  veil_c service install up   start "veil up" at login (systemd user unit / Windows task)

Single node / RDP:
  veil_c                      start the default node (foreground)
  veil_c office               start node "office"
  veil_c office -d            detach a single node
  veil start [name]           same as veil_c [name]
  veil rdp [name]             open tunnel, probe, and launch mstsc (Windows)
  veil_c -l 3333              default node, override local port

Flag mode (no config):
  # Direct (modes A/B/C):
  veil client --server wss://example.com/api/v1/stream --token SECRET --local 2222 --remote 127.0.0.1:22
  # Reverse Relay (mode D — customer behind NAT):
  veil client --server wss://relay.example.com/api/v1/stream --site site-01 --user customer-01 --token SECRET --local 13389 --remote 127.0.0.1:3389

Options:
  --config, -c PATH         Config file (else VEIL_CONFIG, ./veil.json, ~/.config/veil/config.json)
  --node, -n NAME           Node name from config
  --server, -s URL          ws:// or wss:// URL, or tcp://, tls://, quic://host:port with --site
  --site ID                 Relay target site ID (enables Mode D Reverse Relay)
  --user, -u NAME           Relay user principal name (Mode D, optional)
  --token, -t VALUE         Shared secret (never on HTTP — E2E KDF or Relay HMAC proof)
  --e2e-token VALUE         Optional extra Zero-Trust E2E secret with Veil.Agent (Mode D)
  --local, -l HOST:PORT     Local listen address (port-only => 127.0.0.1)
  --remote, -r HOST:PORT    Target on the server host                     [default: 127.0.0.1:22]
  --keep-open               rdp: keep tunnel open after mstsc exits
  --reconnect BOOL          Retry WS connect if handshake fails           [default: true]
  --no-reconnect            Disable reconnect
  --reconnect-delay SEC     Delay between reconnect attempts              [default: 3]
  --connect-timeout SEC     WS connect timeout                            [default: 15]
  --buffer BYTES            Relay buffer size                             [default: 16384]
  --insecure, -k            Skip TLS certificate validation (dev only)
  --verbose, -v             Debug logging
  --quiet, -q               Warnings and errors only
  --daemon, -d              Detach and run in the background
  --pid-file PATH           PID file for --daemon
  --log-file PATH           Log file for --daemon
  --no-probe                up: skip the startup handshake probe per node
  --json                    status: machine-readable output
  --linger                  enable-linger when installing the user service
  --force, -f               Overwrite existing file (init)
  --help, -h                Show this help

Config nodes may set "enabled": false to be skipped by "up" (still startable by name).

Auth model:
  Token is mixed into the E2E session key derivation only.
  The HTTP WebSocket upgrade carries no secret (no header / query / bearer).

Example (SSH via tunnel):
  veil_c init
  # edit ~/.config/veil/config.json
  veil_c up -d
  ssh -p 2222 user@127.0.0.1
""");
    }
}

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Veil.Client;

internal static class ServiceManager
{
    private static readonly Regex SafeNode = new(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$", RegexOptions.Compiled);

    public static int Run(CliState cli)
    {
        var action = cli.Positionals.Count > 1 ? cli.Positionals[1] : "status";
        var node = cli.Node ?? (cli.Positionals.Count > 2 ? cli.Positionals[2] : null);

        return action.ToLowerInvariant() switch
        {
            "install" or "enable" => Install(cli, node),
            "uninstall" or "disable" or "remove" => Uninstall(cli, node),
            "start" => Start(cli, node),
            "stop" => Stop(cli, node),
            "restart" => Restart(cli, node),
            "status" => Status(cli, node),
            "logs" or "log" => Logs(cli, node),
            "help" or "-h" or "--help" => Help(),
            _ => throw new ArgumentException(
                $"Unknown service action '{action}'. Use: install|uninstall|start|stop|restart|status|logs")
        };
    }

    public static int Help()
    {
        Console.WriteLine(
"""
Veil client background service

  veil service install up         run "veil up" (all enabled nodes) at login   ← recommended
  veil service install [node]     run a single node at login
  veil service uninstall [up|node]
  veil service start|stop|restart|status [up|node]
  veil service logs [up|node]

  veil_c up -d                    detach "veil up" without systemd / task scheduler
  veil_c down                     stop it
  veil_c office -d                daemonize a single named node

Linux uses a systemd --user unit (veil-up.service, veil.service or veil@node.service).
Windows creates a logon scheduled task. --daemon works on both.
""");
        return 0;
    }

    /// <summary>Detach <c>veil start [node]</c> as a background process.</summary>
    public static int SpawnDaemon(CliState cli)
        => SpawnDaemon(cli, cli.Node, BuildStartArgs(cli), $"node={cli.Node ?? "(default)"}", "veil service stop" + (cli.Node is null ? "" : " " + cli.Node));

    /// <summary>
    /// Detach <c>veil up [names]</c> as a background process (one process, all nodes).
    /// <paramref name="names"/> are the node names given on the <c>up</c> command line
    /// (empty ⇒ every enabled node).
    /// </summary>
    public static int SpawnUpDaemon(CliState cli, IReadOnlyList<string>? names = null)
    {
        names ??= [];
        if (UnitManaged(UpRunner.Key))
        {
            // The unit's ExecStart is fixed at install time (`veil up`, all enabled nodes). Handing
            // off would silently start a different node set / drop the flags the user just typed.
            var extra = new List<string>();
            if (names.Count > 0) extra.Add("node names (" + string.Join(" ", names) + ")");
            var flags = UpTunnelFlags(cli);
            if (flags.Count > 0) extra.Add(string.Join(" ", flags));
            if (extra.Count > 0)
                throw new ArgumentException(
                    $"veil-up.service is managed by systemd and always runs `veil up` (all enabled nodes); " +
                    $"{string.Join(" and ", extra)} would be ignored. " +
                    "Run `veil up ...` in the foreground, edit the config, or `veil service uninstall up` first.");
            return Systemctl("start", UnitName(UpRunner.Key));
        }
        return SpawnDaemon(cli, UpRunner.Key, BuildUpArgs(cli, names), "up", "veil down");
    }

    public static int Down(CliState cli)
    {
        var r = Stop(cli, UpRunner.Key);
        UpStatusStore.Delete(); // the process was killed, it could not clean up itself
        return r;
    }

    private static int SpawnDaemon(CliState cli, string? key, List<string> args, string label, string stopHint)
    {
        var pidPath = string.IsNullOrWhiteSpace(cli.PidFile) ? PidPath(key) : ConfigStore.ExpandHome(cli.PidFile);
        var logPath = string.IsNullOrWhiteSpace(cli.LogFile) ? LogPath(key) : ConfigStore.ExpandHome(cli.LogFile);

        if (TryReadAlivePid(pidPath, out var existing))
            throw new ArgumentException($"already running (pid {existing}, {pidPath})");

        var exe = ResolveClientExe();
        Directory.CreateDirectory(Path.GetDirectoryName(pidPath)!);
        Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);

        var psi = new ProcessStartInfo
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };

        if (OperatingSystem.IsLinux() && File.Exists("/usr/bin/setsid"))
        {
            psi.FileName = "/usr/bin/setsid";
            psi.ArgumentList.Add(exe);
        }
        else
        {
            psi.FileName = exe;
        }

        foreach (var a in args)
            psi.ArgumentList.Add(a);

        psi.Environment["VEIL_LOG"] = logPath;
        psi.Environment["VEIL_PID"] = pidPath;

        var p = Process.Start(psi) ?? throw new InvalidOperationException("failed to start daemon process");
        File.WriteAllText(pidPath, p.Id.ToString());

        Thread.Sleep(300);
        if (p.HasExited)
        {
            TryDelete(pidPath);
            throw new InvalidOperationException(
                $"daemon exited immediately (code {p.ExitCode}). See {logPath}");
        }

        Console.WriteLine($"started pid={p.Id} {label}");
        Console.WriteLine($"log  {logPath}");
        Console.WriteLine($"pid  {pidPath}");
        Console.WriteLine($"stop: {stopHint}");
        return 0;
    }

    /// <summary>Keep at most one rotated copy so daemon logs cannot grow without bound.</summary>
    internal const long MaxLogBytes = 5 * 1024 * 1024;

    public static void ApplyIoRedirect()
    {
        var log = Environment.GetEnvironmentVariable("VEIL_LOG");
        if (string.IsNullOrWhiteSpace(log))
            return;

        var path = ConfigStore.ExpandHome(log);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var writer = new RotatingLogWriter(path, MaxLogBytes);
        Console.SetOut(writer);
        Console.SetError(writer);
    }

    public static void WriteOwnPid(string? explicitPath)
    {
        var path = !string.IsNullOrWhiteSpace(explicitPath)
            ? explicitPath
            : Environment.GetEnvironmentVariable("VEIL_PID");
        if (string.IsNullOrWhiteSpace(path))
            return;

        path = ConfigStore.ExpandHome(path);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, Environment.ProcessId.ToString());
    }

    public static void RegisterShutdownSignals()
    {
        if (OperatingSystem.IsWindows())
            return;

        PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx =>
        {
            ctx.Cancel = true;
            AppShutdown.Request();
        });
        PosixSignalRegistration.Create(PosixSignal.SIGINT, ctx =>
        {
            ctx.Cancel = true;
            AppShutdown.Request();
        });
        PosixSignalRegistration.Create(PosixSignal.SIGHUP, ctx =>
        {
            ctx.Cancel = true;
        });
    }

    private static int Install(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (OperatingSystem.IsWindows())
            return InstallWindows(cli, node);
        return InstallSystemd(cli, node);
    }

    private static int Uninstall(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (OperatingSystem.IsWindows())
            return UninstallWindows(node);
        return UninstallSystemd(node);
    }

    private static int Start(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (UnitManaged(node))
            return Systemctl("start", UnitName(node));
        return Spawn(cli, node);
    }

    /// <summary>Plain daemon spawn. <c>service … up</c> has no node list, so <c>up</c> runs all enabled nodes.</summary>
    private static int Spawn(CliState cli, string? node)
        => IsUp(node) ? SpawnUpDaemon(cli, []) : SpawnDaemon(WithNode(cli, node));

    private static bool IsUp(string? node)
        => node is not null && node.Equals(UpRunner.Key, StringComparison.OrdinalIgnoreCase);

    private static int Stop(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (UnitManaged(node))
            return Systemctl("stop", UnitName(node));
        return StopPid(cli, node);
    }

    private static int Restart(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (UnitManaged(node))
            return Systemctl("restart", UnitName(node));
        StopPid(cli, node);
        return Spawn(cli, node);
    }

    private static int Status(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (UnitManaged(node))
            return Systemctl("status", UnitName(node), "--no-pager");

        var pidPath = string.IsNullOrWhiteSpace(cli.PidFile) ? PidPath(node) : ConfigStore.ExpandHome(cli.PidFile);
        if (TryReadAlivePid(pidPath, out var pid))
        {
            Console.WriteLine($"running pid={pid}");
            Console.WriteLine($"pidfile {pidPath}");
            Console.WriteLine($"log     {LogPath(node)}");
            return 0;
        }

        Console.WriteLine("stopped");
        return 3;
    }

    private static int Logs(CliState cli, string? node)
    {
        EnsureNodeName(node);
        if (UnitManaged(node))
            return SystemctlFollowLogs(UnitName(node));

        var log = string.IsNullOrWhiteSpace(cli.LogFile) ? LogPath(node) : ConfigStore.ExpandHome(cli.LogFile);
        if (!File.Exists(log))
        {
            Console.Error.WriteLine($"no log at {log}");
            return 1;
        }

        Console.WriteLine(File.ReadAllText(log));
        return 0;
    }

    private static int InstallSystemd(CliState cli, string? node)
    {
        if (!HasSystemdUser())
        {
            Console.Error.WriteLine("systemd --user is not available; starting as a daemon instead.");
            return Spawn(cli, node);
        }

        var dir = UnitDir();
        Directory.CreateDirectory(dir);
        var unitFile = WriteUnitFile(dir, cli, node);

        var unit = UnitName(node);
        var r = Systemctl("daemon-reload");
        if (r != 0) return r;
        r = Systemctl("enable", "--now", unit);
        if (r != 0) return r;

        if (cli.Linger)
            TryLinger();

        Console.WriteLine($"installed {unit}");
        Console.WriteLine($"unit  {unitFile}");
        Console.WriteLine("stop:    veil service stop" + (node is null ? "" : " " + node));
        Console.WriteLine("logs:    veil service logs" + (node is null ? "" : " " + node));
        Console.WriteLine("disable: veil service uninstall" + (node is null ? "" : " " + node));
        if (!cli.Linger)
            Console.WriteLine("linger:  veil service install --linger   # start even before login (optional)");
        return 0;
    }

    private static int UninstallSystemd(string? node)
    {
        var dir = UnitDir();
        if (UnitFileExists(node))
        {
            if (HasSystemdUser())
                Systemctl("disable", "--now", UnitName(node));

            // Remove the unit file so a later `up -d` / `down` goes back to the pid-file path.
            // The veil@.service template is shared by every named node: keep it while any
            // other instance is still enabled.
            if (!IsTemplate(node) || !AnyTemplateInstanceEnabled(dir))
                TryDelete(Path.Combine(dir, UnitFileName(node)));

            if (HasSystemdUser())
                Systemctl("daemon-reload");
        }

        StopPid(new CliState(), node);
        Console.WriteLine($"uninstalled {UnitName(node)}");
        return 0;
    }

    private static bool IsTemplate(string? node) => node is not null && !IsUp(node);

    private static bool AnyTemplateInstanceEnabled(string dir)
    {
        try
        {
            return Directory.Exists(Path.Combine(dir, "default.target.wants")) &&
                   Directory.EnumerateFiles(Path.Combine(dir, "default.target.wants"), "veil@*.service").Any();
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Write only the unit for the thing being installed. Returns the file path.</summary>
    private static string WriteUnitFile(string dir, CliState cli, string? node)
    {
        var (defaultUnit, instanceUnit, upUnit) = RenderUnits(cli);
        var text = node is null ? defaultUnit : IsUp(node) ? upUnit : instanceUnit;
        var path = Path.Combine(dir, UnitFileName(node));
        File.WriteAllText(path, text + Environment.NewLine);
        return path;
    }

    private static (string DefaultUnit, string InstanceUnit, string UpUnit) RenderUnits(CliState cli)
    {
        var exe = ResolveClientExe();
        var configArg = string.IsNullOrWhiteSpace(cli.ConfigPath)
            ? ""
            : $" --config {Quote(ConfigStore.ExpandHome(cli.ConfigPath))}";

        var defaultUnit = $"""
            [Unit]
            Description=Veil WebSocket TCP tunnel client (default node)
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart={Quote(exe)} start{configArg}
            Restart=always
            RestartSec=3
            KillSignal=SIGTERM
            TimeoutStopSec=15
            WorkingDirectory=%h

            [Install]
            WantedBy=default.target
            """;

        var instanceUnit = $"""
            [Unit]
            Description=Veil WebSocket TCP tunnel client (%i)
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart={Quote(exe)} start %i{configArg}
            Restart=always
            RestartSec=3
            KillSignal=SIGTERM
            TimeoutStopSec=15
            WorkingDirectory=%h

            [Install]
            WantedBy=default.target
            """;

        var upUnit = $"""
            [Unit]
            Description=Veil WebSocket TCP tunnel client (all enabled nodes)
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart={Quote(exe)} up{configArg}
            Restart=always
            RestartSec=3
            KillSignal=SIGTERM
            TimeoutStopSec=15
            WorkingDirectory=%h

            [Install]
            WantedBy=default.target
            """;

        return (defaultUnit, instanceUnit, upUnit);
    }

    private static int InstallWindows(CliState cli, string? node)
    {
        var exe = ResolveClientExe();
        var args = new StringBuilder(IsUp(node) ? "up" : "start");
        if (!string.IsNullOrWhiteSpace(node) && !IsUp(node))
            args.Append(' ').Append(node);
        if (!string.IsNullOrWhiteSpace(cli.ConfigPath))
            args.Append(" --config ").Append(Quote(ConfigStore.ExpandHome(cli.ConfigPath)));

        var task = TaskName(node);
        var tr = $"{Quote(exe)} {args}";
        var r = RunTool("schtasks", "/Create", "/TN", task, "/TR", tr, "/SC", "ONLOGON", "/RL", "LIMITED", "/F");
        if (r.ExitCode != 0)
        {
            Console.Error.WriteLine(r.Text);
            Console.Error.WriteLine("schtasks failed; starting as a daemon instead.");
            return Spawn(cli, node);
        }

        RunTool("schtasks", "/Run", "/TN", task);
        Console.WriteLine($"installed scheduled task {task} (ONLOGON)");
        Console.WriteLine("stop: veil service stop" + (node is null ? "" : " " + node));
        return 0;
    }

    private static int UninstallWindows(string? node)
    {
        var task = TaskName(node);
        RunTool("schtasks", "/End", "/TN", task);
        RunTool("schtasks", "/Delete", "/TN", task, "/F");
        StopPid(new CliState(), node);
        Console.WriteLine($"uninstalled {task}");
        return 0;
    }

    private static int StopPid(CliState cli, string? node)
    {
        var pidPath = string.IsNullOrWhiteSpace(cli.PidFile) ? PidPath(node) : ConfigStore.ExpandHome(cli.PidFile);
        if (!TryReadAlivePid(pidPath, out var pid))
        {
            TryDelete(pidPath);
            return 0;
        }

        try
        {
            var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            if (!p.WaitForExit(8000))
                Console.Error.WriteLine($"pid {pid} did not exit");
        }
        catch (ArgumentException)
        {
            // already gone
        }

        TryDelete(pidPath);
        Console.WriteLine($"stopped pid={pid}");
        return 0;
    }

    private static int Systemctl(params string[] args)
    {
        var full = new string[args.Length + 1];
        full[0] = "--user";
        Array.Copy(args, 0, full, 1, args.Length);
        var r = RunTool("systemctl", full);
        if (!string.IsNullOrWhiteSpace(r.Text))
            Console.Write(r.Text.EndsWith('\n') ? r.Text : r.Text + Environment.NewLine);
        return r.ExitCode;
    }

    private static int SystemctlFollowLogs(string unit)
    {
        var psi = new ProcessStartInfo("journalctl")
        {
            UseShellExecute = false
        };
        psi.ArgumentList.Add("--user");
        psi.ArgumentList.Add("-u");
        psi.ArgumentList.Add(unit);
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add("-n");
        psi.ArgumentList.Add("100");
        var p = Process.Start(psi);
        p?.WaitForExit();
        return p?.ExitCode ?? 1;
    }

    private static bool HasSystemdUser()
    {
        if (!OperatingSystem.IsLinux())
            return false;
        try
        {
            var r = RunTool("systemctl", "--user", "is-system-running");
            var t = r.Text.Trim();
            return t is "running" or "degraded";
        }
        catch
        {
            return false;
        }
    }

    private static bool UnitFileExists(string? node)
        => File.Exists(Path.Combine(UnitDir(), UnitFileName(node)));

    private static string UnitFileName(string? node)
        => node is null ? "veil.service" : IsUp(node) ? "veil-up.service" : "veil@.service";

    /// <summary>
    /// True only when systemd actually owns this unit: the file is present <em>and</em> the
    /// unit is enabled or currently active. A unit file lying around on disk (e.g. left by an
    /// older install or written for a different node) must not hijack <c>up -d</c> / <c>down</c>.
    /// </summary>
    private static bool UnitManaged(string? node)
    {
        if (!OperatingSystem.IsLinux() || !UnitFileExists(node) || !HasSystemdUser())
            return false;

        var unit = UnitName(node);
        try
        {
            if (RunTool("systemctl", "--user", "is-enabled", unit).ExitCode == 0)
                return true;
            return RunTool("systemctl", "--user", "is-active", unit).ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static void TryLinger()
    {
        try
        {
            var user = Environment.UserName;
            var r = RunTool("loginctl", "enable-linger", user);
            if (r.ExitCode == 0)
                Console.WriteLine($"linger enabled for {user}");
            else
                Console.Error.WriteLine($"linger failed: {r.Text.Trim()}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"linger failed: {ex.Message}");
        }
    }

    private static CliState WithNode(CliState cli, string? node)
    {
        if (node is not null)
            cli.Node = node;
        return cli;
    }

    internal static List<string> BuildStartArgs(CliState cli)
    {
        var a = new List<string> { "start" };
        if (!string.IsNullOrWhiteSpace(cli.Node))
            a.Add(cli.Node);
        AddConfigArg(a, cli);
        if (!string.IsNullOrWhiteSpace(cli.Server))
        {
            a.Add("--server");
            a.Add(cli.Server);
        }
        if (!string.IsNullOrWhiteSpace(cli.Site))
        {
            a.Add("--site");
            a.Add(cli.Site);
        }
        if (!string.IsNullOrWhiteSpace(cli.User))
        {
            a.Add("--user");
            a.Add(cli.User);
        }
        if (!string.IsNullOrWhiteSpace(cli.Token))
        {
            a.Add("--token");
            a.Add(cli.Token);
        }
        if (!string.IsNullOrWhiteSpace(cli.E2eToken))
        {
            a.Add("--e2e-token");
            a.Add(cli.E2eToken);
        }
        if (!string.IsNullOrWhiteSpace(cli.Local))
        {
            a.Add("--local");
            a.Add(cli.Local);
        }
        if (!string.IsNullOrWhiteSpace(cli.Remote))
        {
            a.Add("--remote");
            a.Add(cli.Remote);
        }
        AddReconnectArg(a, cli);
        if (cli.Insecure == true)
            a.Add("--insecure");
        if (cli.LogLevel == LogLevel.Debug)
            a.Add("-v");
        if (cli.LogLevel == LogLevel.Warn)
            a.Add("-q");
        return a;
    }

    /// <summary>
    /// Both values must reach the child: an explicit <c>--reconnect true</c> overrides a
    /// per-node <c>"reconnect": false</c> in the config, exactly as it does in the foreground.
    /// </summary>
    private static void AddReconnectArg(List<string> a, CliState cli)
    {
        switch (cli.Reconnect)
        {
            case false:
                a.Add("--no-reconnect");
                break;
            case true:
                a.Add("--reconnect");
                a.Add("true");
                break;
        }
    }

    /// <summary>
    /// The daemon runs with the home directory as cwd, so pin the config to an absolute path.
    /// Also pins a config that was only found via ./veil.json so the child sees the same file.
    /// </summary>
    private static void AddConfigArg(List<string> a, CliState cli)
    {
        var path = ConfigStore.FindExisting(cli.ConfigPath);
        if (string.IsNullOrWhiteSpace(path))
            return;
        a.Add("--config");
        a.Add(Path.GetFullPath(path));
    }

    /// <summary>
    /// Argv for a detached <c>veil up</c>. <paramref name="names"/> is the explicit node list
    /// (empty ⇒ all enabled); callers must pass the names from the <c>up</c> verb only.
    /// Tunnel flags that make sense for several nodes at once are forwarded as-is.
    /// </summary>
    internal static List<string> BuildUpArgs(CliState cli, IEnumerable<string> names)
    {
        var a = new List<string> { "up" };
        a.AddRange(names);
        AddConfigArg(a, cli);
        a.AddRange(UpTunnelFlags(cli));
        if (cli.LogLevel == LogLevel.Debug)
            a.Add("-v");
        if (cli.LogLevel == LogLevel.Warn)
            a.Add("-q");
        return a;
    }

    /// <summary>The <c>up</c> flags that change tunnel behaviour (not config path / verbosity).</summary>
    internal static List<string> UpTunnelFlags(CliState cli)
    {
        var a = new List<string>();
        if (cli.NoProbe)
            a.Add("--no-probe");
        if (cli.Insecure == true)
            a.Add("--insecure");
        AddReconnectArg(a, cli);
        if (cli.ReconnectDelay is { } rd)
        {
            a.Add("--reconnect-delay");
            a.Add(rd.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        if (cli.ConnectTimeout is { } ctimeout)
        {
            a.Add("--connect-timeout");
            a.Add(ctimeout.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        if (cli.BufferSize is { } buf)
        {
            a.Add("--buffer");
            a.Add(buf.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return a;
    }

    internal static string ResolveClientExe()
    {
        var proc = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(proc) && File.Exists(proc))
        {
            var name = Path.GetFileNameWithoutExtension(proc);
            if (name.Equals("veil", StringComparison.OrdinalIgnoreCase))
                return Path.GetFullPath(proc);
        }

        var dir = AppContext.BaseDirectory;
        foreach (var candidate in new[]
                 {
                     Path.Combine(dir, OperatingSystem.IsWindows() ? "veil.exe" : "veil"),
                     Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "bin",
                         OperatingSystem.IsWindows() ? "veil.exe" : "veil")
                 })
        {
            if (File.Exists(candidate))
                return Path.GetFullPath(candidate);
        }

        throw new InvalidOperationException("cannot locate veil executable");
    }

    internal static string StateDir()
    {
        if (OperatingSystem.IsWindows())
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "veil");

        var xdg = Environment.GetEnvironmentVariable("XDG_STATE_HOME");
        if (string.IsNullOrWhiteSpace(xdg))
            xdg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "state");
        return Path.Combine(xdg, "veil");
    }

    internal static string UnitDir()
    {
        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (string.IsNullOrWhiteSpace(xdg))
            xdg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return Path.Combine(xdg, "systemd", "user");
    }

    internal static string PidPath(string? node)
        => Path.Combine(StateDir(), string.IsNullOrWhiteSpace(node) ? "veil.pid" : $"veil-{node}.pid");

    internal static string LogPath(string? node)
        => Path.Combine(StateDir(), string.IsNullOrWhiteSpace(node) ? "veil.log" : $"veil-{node}.log");

    internal static string UnitName(string? node)
        => string.IsNullOrWhiteSpace(node) ? "veil.service"
            : IsUp(node) ? "veil-up.service"
            : $"veil@{node}.service";

    internal static string TaskName(string? node)
        => string.IsNullOrWhiteSpace(node) ? "Veil" : $"Veil-{node}";

    private static void EnsureNodeName(string? node)
    {
        if (node is null)
            return;
        if (!SafeNode.IsMatch(node))
            throw new ArgumentException($"invalid node name '{node}' (use letters, digits, _ or -)");
    }

    internal static bool TryReadAlivePid(string path, out int pid)
    {
        pid = 0;
        if (!File.Exists(path))
            return false;
        if (!int.TryParse(File.ReadAllText(path).Trim(), out pid) || pid <= 0)
            return false;
        return IsVeilProcessAlive(pid);
    }

    /// <summary>
    /// Alive and actually a veil process. Guards against a stale PID file whose number was
    /// reused by an unrelated process after reboot.
    /// </summary>
    internal static bool IsVeilProcessAlive(int pid)
    {
        if (pid <= 0)
            return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            if (p.HasExited)
                return false;
            var name = p.ProcessName;
            if (name.Equals("veil", StringComparison.OrdinalIgnoreCase)
                || name.Equals("veil_c", StringComparison.OrdinalIgnoreCase))
                return true;

            // `dotnet veil.dll` during development. A bare "dotnet" name is not enough — the SDK,
            // another app or a build server reusing the pid would count as us.
            return name.Equals("dotnet", StringComparison.OrdinalIgnoreCase) && IsVeilDotnetCommandLine(pid);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// True when the process' argv names our assembly as the entrypoint. Only the entry position
    /// counts — <c>dotnet [exec] [host options] &lt;app.dll&gt; [app args]</c> — so a tool that merely
    /// takes <c>veil.dll</c> as input (<c>dotnet exec ilverify.dll …/veil.dll</c>) or a build that
    /// mentions the project path does not pass. Those are exactly the kinds of processes that reuse
    /// a pid after a <c>kill -9</c>.
    /// </summary>
    private static bool IsVeilDotnetCommandLine(int pid)
    {
        var argv = ReadCommandLine(pid);
        if (argv is null || argv.Length < 2)
            return false; // unknown ⇒ not us; a stale pid file must never fake "running"

        var i = 1;
        if (argv[i].Equals("exec", StringComparison.OrdinalIgnoreCase))
            i++;

        // Skip muxer/host options. Those listed take a value; anything else starting with "--"
        // (e.g. --roll-forward-on-no-candidate-fx is also valued but obsolete) is treated as a flag.
        while (i < argv.Length && argv[i].StartsWith("--", StringComparison.Ordinal))
        {
            i += argv[i].ToLowerInvariant() switch
            {
                "--runtimeconfig" or "--depsfile" or "--additionalprobingpath"
                    or "--fx-version" or "--roll-forward" or "--additional-deps" => 2,
                _ => 1,
            };
        }
        if (i >= argv.Length)
            return false;

        var entry = Path.GetFileName(argv[i].Trim('"'));
        return entry.Equals("veil.dll", StringComparison.OrdinalIgnoreCase);
    }

    private static string[]? ReadCommandLine(int pid)
    {
        try
        {
            if (OperatingSystem.IsLinux())
                return File.ReadAllText($"/proc/{pid}/cmdline")
                    .Split('\0', StringSplitOptions.RemoveEmptyEntries);

            if (OperatingSystem.IsMacOS())
            {
                var r = RunTool("ps", "-o", "args=", "-p", pid.ToString());
                return r.ExitCode == 0
                    ? r.Text.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    : null;
            }
        }
        catch
        {
            // fall through
        }

        // Windows: no cheap cross-process argv; published veil.exe is matched by name above.
        return null;
    }

    private static string Quote(string path)
        => path.Contains(' ') ? $"\"{path}\"" : path;

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch { /* ignore */ }
    }

    private static (int ExitCode, string Text) RunTool(string file, params string[] args)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"failed to start {file}");
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout + stderr);
    }
}

/// <summary>
/// Append-only log sink that rotates <c>path</c> → <c>path.1</c> once it passes
/// <c>maxBytes</c>. The size is checked on every write because the daemon is long-lived.
/// <see cref="Console.SetOut"/> wraps it in a synchronized writer; the lock here also
/// covers the reopen.
/// </summary>
internal sealed class RotatingLogWriter : TextWriter
{
    private readonly string _path;
    private readonly long _maxBytes;
    private readonly object _gate = new();
    private readonly UTF8Encoding _utf8 = new(false);
    private FileStream _fs;
    private long _written;

    public RotatingLogWriter(string path, long maxBytes)
    {
        _path = path;
        _maxBytes = maxBytes;
        RotateIfLarge();
        _fs = Open();
        _written = _fs.Length;
    }

    public override Encoding Encoding => _utf8;

    public override void Write(char value) => Write(value.ToString());

    public override void Write(char[] buffer, int index, int count) => Write(new string(buffer, index, count));

    public override void Write(ReadOnlySpan<char> buffer) => Write(buffer.ToString());

    public override void WriteLine(string? value) => Write((value ?? "") + NewLine);

    public override void WriteLine(ReadOnlySpan<char> buffer) => Write(buffer.ToString() + NewLine);

    public override void WriteLine() => Write(NewLine);

    public override void Write(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return;
        var bytes = _utf8.GetBytes(value);
        lock (_gate)
        {
            try
            {
                if (_written + bytes.Length > _maxBytes && _written > 0)
                    Rotate();
                _fs.Write(bytes, 0, bytes.Length);
                _fs.Flush();
                _written += bytes.Length;
            }
            catch
            {
                // never let logging kill the tunnel
            }
        }
    }

    public override void Flush()
    {
        lock (_gate)
        {
            try { _fs.Flush(); } catch { /* ignore */ }
        }
    }

    private void Rotate()
    {
        try { _fs.Dispose(); } catch { /* ignore */ }
        try { File.Move(_path, _path + ".1", overwrite: true); } catch { /* keep appending */ }
        _fs = Open();
        _written = _fs.Length;
    }

    private void RotateIfLarge()
    {
        try
        {
            var fi = new FileInfo(_path);
            if (fi.Exists && fi.Length > _maxBytes)
                File.Move(_path, _path + ".1", overwrite: true);
        }
        catch
        {
            // best effort
        }
    }

    private FileStream Open()
        => new(_path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            lock (_gate)
            {
                try { _fs.Flush(); } catch { /* ignore */ }
                try { _fs.Dispose(); } catch { /* ignore */ }
            }
        }
        base.Dispose(disposing);
    }
}

internal static class AppShutdown
{
    public static readonly CancellationTokenSource Cts = new();

    public static CancellationToken Token => Cts.Token;

    public static void Request()
    {
        try { Cts.Cancel(); } catch { /* ignore */ }
    }
}

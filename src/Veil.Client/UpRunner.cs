using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Veil.Client;

/// <summary>
/// <c>veil up</c>: run every enabled node (or the named ones) inside one process.
/// Each node gets its own <see cref="TunnelClient"/>; one node failing to bind or
/// failing its probe does not stop the others.
/// </summary>
internal static class UpRunner
{
    public const string Key = "up";

    public static async Task<int> RunAsync(CliState cli, ClientConfig cfg)
    {
        var names = cli.Positionals.Skip(1).ToList();
        var nodes = cfg.SelectForUp(names);
        if (nodes.Count == 0)
            throw new ArgumentException(
                $"No enabled nodes in {cfg.Path}. Set \"enabled\": true or name the nodes: veil up home office");

        RejectSingleNodeFlags(cli);
        Core.VeilNetPlan.ValidateGroup(nodes.Select(n => n.VeilNet).OfType<Core.VeilNetOptions>());

        if (cli.Daemon)
            return ServiceManager.SpawnUpDaemon(cli, names);

        var pidPath = string.IsNullOrWhiteSpace(cli.PidFile)
            ? ServiceManager.PidPath(Key)
            : ConfigStore.ExpandHome(cli.PidFile);
        if (ServiceManager.TryReadAlivePid(pidPath, out var existing) && existing != Environment.ProcessId)
            throw new ArgumentException($"veil up is already running (pid {existing}). Use: veil down");

        var level = cli.LogLevel ?? LogLevel.Info;
        var log = new Log(level, "up");
        ServiceManager.WriteOwnPid(pidPath);

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            log.Info("shutting down…");
            AppShutdown.Request();
        };

        var status = new UpStatus
        {
            Pid = Environment.ProcessId,
            Config = cfg.Path,
            StartedAt = DateTimeOffset.Now
        };

        // Publish "pending" for every node right after the pid file, before any bind, so
        // `veil status` never sees our own listeners as port-busy during startup.
        foreach (var node in nodes)
        {
            status.Nodes[node.Name] = new UpNodeStatus
            {
                State = UpNodeStatus.Pending,
                Local = node.Local,
                Remote = node.Remote ?? "127.0.0.1:22",
                Site = node.Site,
                Server = node.Server,
                Enabled = node.Enabled
            };
        }
        UpStatusStore.Save(status);

        var running = new List<(NodeConfig Node, TunnelClient Client, UpNodeStatus State)>();

        // 1) Bind every listener first so port conflicts show up immediately.
        foreach (var node in nodes)
        {
            var st = status.Nodes[node.Name];

            try
            {
                var opt = ConfigStore.ToOptions(node, ForNode(cli));
                var client = new TunnelClient(opt, new Log(opt.LogLevel, node.Name));
                if (opt.VeilNet != null) st.Local = opt.VeilNet.Interface;
                else
                {
                    var ep = client.Listen();
                    st.Local = $"{ep.Address}:{ep.Port}";
                }
                st.State = UpNodeStatus.Listening;
                running.Add((node, client, st));
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse)
            {
                st.State = UpNodeStatus.Failed;
                st.Error = $"local port in use ({node.Local})";
                log.Error($"{node.Name}: {st.Error}");
            }
            catch (Exception ex)
            {
                st.State = UpNodeStatus.Failed;
                st.Error = ex.Message;
                log.Error($"{node.Name}: {ex.Message}");
            }
        }

        UpStatusStore.Save(status);

        if (running.Count == 0)
        {
            log.Error("no node could start");
            Cleanup(pidPath);
            return 1;
        }

        // 2) Start every accept loop right away. The probe below runs on its own WebSocket and
        //    must never gate accepting: one slow / unreachable node would otherwise leave
        //    every healthy node's ssh stuck in the kernel backlog until its probe times out.
        var relays = running
            .Select(r => RunOne(r.Node, r.Client, r.State, status, log))
            .ToList();

        // 3) Probe each bound node once so a bad token / unreachable server is visible now,
        //    not on the first ssh attempt. Runs concurrently with the accept loops.
        Task probes = Task.CompletedTask;
        if (!cli.NoProbe)
        {
            var probeNodes = running.Where(r => r.Node.VeilNet == null).ToArray();
            foreach (var r in probeNodes)
                r.State.Probe = UpNodeStatus.ProbePending;
            UpStatusStore.Save(status);

            probes = Task.WhenAll(probeNodes.Select(async r =>
            {
                var result = await r.Client.ProbeAsync(AppShutdown.Token).ConfigureAwait(false);
                // The accept loop may mark this row Failed at the same time; mutate under the
                // store lock and never let a good probe erase a "listener stopped" reason.
                UpStatusStore.Update(status, () =>
                {
                    if (result.Ok)
                    {
                        r.State.Probe = UpNodeStatus.ProbeOk;
                        if (r.State.State == UpNodeStatus.Listening)
                            r.State.Error = null;
                    }
                    else
                    {
                        r.State.Probe = UpNodeStatus.ProbeFailed;
                        r.State.Error ??= result.Error;
                    }
                });
                if (result.Ok)
                    log.Info($"{r.Node.Name}: probe ok ({r.State.Local} → {r.State.Remote})");
                else
                    log.Warn($"{r.Node.Name}: probe failed: {result.Error} (listener stays up, will retry per connection)");
            }));
        }

        var failed = status.Nodes.Values.Count(s => s.State == UpNodeStatus.Failed);
        log.Info($"{running.Count} listening, {failed} failed. stop: veil down");

        // 4) Relay until cancelled.
        try
        {
            try { await probes.ConfigureAwait(false); } catch { /* per-node errors are already recorded */ }
            await Task.WhenAll(relays).ConfigureAwait(false);
        }
        finally
        {
            Cleanup(pidPath);
        }

        return 0;
    }

    /// <summary>
    /// Tunnel flags that apply equally to every node are carried over from the <c>up</c>
    /// command line; per-node identity (server/token/local/remote) stays in the config.
    /// </summary>
    private static CliState ForNode(CliState cli) => new()
    {
        LogLevel = cli.LogLevel,
        Insecure = cli.Insecure,
        Reconnect = cli.Reconnect,
        ReconnectDelay = cli.ReconnectDelay,
        ConnectTimeout = cli.ConnectTimeout,
        BufferSize = cli.BufferSize
    };

    private static void RejectSingleNodeFlags(CliState cli)
    {
        var bad = new List<string>();
        if (!string.IsNullOrWhiteSpace(cli.Server)) bad.Add("--server");
        if (!string.IsNullOrWhiteSpace(cli.Site)) bad.Add("--site");
        if (!string.IsNullOrWhiteSpace(cli.User)) bad.Add("--user");
        if (!string.IsNullOrWhiteSpace(cli.Token)) bad.Add("--token");
        if (!string.IsNullOrWhiteSpace(cli.E2eToken)) bad.Add("--e2e-token");
        if (!string.IsNullOrWhiteSpace(cli.Local)) bad.Add("--local");
        if (!string.IsNullOrWhiteSpace(cli.Remote)) bad.Add("--remote");
        if (!string.IsNullOrWhiteSpace(cli.Node)) bad.Add("--node");
        if (bad.Count > 0)
            throw new ArgumentException(
                $"{string.Join(", ", bad)}: single-node only, not accepted by `up`. " +
                "Name the nodes instead (`veil up home office`), use `veil start <name> ...`, " +
                "or set the value per node in the config.");
    }

    private static async Task RunOne(NodeConfig node, TunnelClient client, UpNodeStatus st, UpStatus status, Log log)
    {
        try
        {
            await client.RunAsync(AppShutdown.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (AppShutdown.Token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            UpStatusStore.Update(status, () =>
            {
                st.State = UpNodeStatus.Failed;
                st.Error = ex.Message;
            });
            log.Error($"{node.Name}: listener stopped: {ex.Message}");
        }
    }

    private static void Cleanup(string pidPath)
    {
        try { File.Delete(pidPath); } catch { /* ignore */ }
        UpStatusStore.Delete();
    }
}

internal sealed class UpStatus
{
    public int Pid { get; set; }
    public string Config { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public Dictionary<string, UpNodeStatus> Nodes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    // ConfigStore.Load records absolute paths. A node name alone is only unique per file.
    internal bool BelongsTo(string? path) =>
        !string.IsNullOrEmpty(path) && string.Equals(Config, path, OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
}

internal sealed class UpNodeStatus
{
    /// <summary>Selected for this run, listener not bound yet (startup window).</summary>
    public const string Pending = "pending";
    public const string Listening = "listening";
    public const string Failed = "failed";

    public const string ProbeSkipped = "skipped";
    /// <summary>Status file unavailable; only the port tells us the node is up.</summary>
    public const string ProbeUnknown = "unknown";
    public const string ProbePending = "pending";
    public const string ProbeOk = "ok";
    public const string ProbeFailed = "failed";

    public string State { get; set; } = Failed;
    public bool Enabled { get; set; } = true;
    public string? Local { get; set; }
    public string? Remote { get; set; }
    public string? Site { get; set; }
    public string? Server { get; set; }
    public string Probe { get; set; } = ProbeSkipped;
    public string? Error { get; set; }
}

internal static class UpStatusStore
{
    private static readonly JsonSerializerOptions Opts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly object Gate = new();

    public static string Path()
        => System.IO.Path.Combine(ServiceManager.StateDir(), "veil-up.status.json");

    public static void Save(UpStatus status)
    {
        lock (Gate)
            SaveLocked(status);
    }

    /// <summary>
    /// Apply <paramref name="mutate"/> and persist in one critical section, so a concurrent
    /// serialize never sees a half-updated node row.
    /// </summary>
    public static void Update(UpStatus status, Action mutate)
    {
        lock (Gate)
        {
            mutate();
            SaveLocked(status);
        }
    }

    private static void SaveLocked(UpStatus status)
    {
        status.UpdatedAt = DateTimeOffset.Now;
        var path = Path();
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(status, Opts));
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>Load the status written by a live <c>veil up</c>; null when none is running.</summary>
    public static UpStatus? TryLoadLive()
    {
        var path = Path();
        if (!File.Exists(path))
            return null;
        try
        {
            var st = JsonSerializer.Deserialize<UpStatus>(File.ReadAllText(path), Opts);
            if (st is null || !ServiceManager.IsVeilProcessAlive(st.Pid))
                return null;
            return st;
        }
        catch
        {
            return null;
        }
    }

    public static void Delete()
    {
        try { File.Delete(Path()); } catch { /* ignore */ }
    }
}

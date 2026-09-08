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

        if (cli.Daemon)
            return ServiceManager.SpawnUpDaemon(cli);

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

        var running = new List<(NodeConfig Node, TunnelClient Client, UpNodeStatus State)>();

        // 1) Bind every listener first so port conflicts show up immediately.
        foreach (var node in nodes)
        {
            var st = new UpNodeStatus
            {
                Local = node.Local,
                Remote = node.Remote ?? "127.0.0.1:22",
                Server = node.Server,
                Enabled = node.Enabled
            };
            status.Nodes[node.Name] = st;

            try
            {
                var opt = ConfigStore.ToOptions(node, new CliState { LogLevel = cli.LogLevel });
                var client = new TunnelClient(opt, new Log(opt.LogLevel, node.Name));
                var ep = client.Listen();
                st.Local = $"{ep.Address}:{ep.Port}";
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

        // 2) Probe each bound node once so a bad token / unreachable server is visible now,
        //    not on the first ssh attempt.
        if (!cli.NoProbe)
        {
            await Task.WhenAll(running.Select(async r =>
            {
                r.State.Probe = UpNodeStatus.ProbePending;
                var result = await r.Client.ProbeAsync(AppShutdown.Token).ConfigureAwait(false);
                if (result.Ok)
                {
                    r.State.Probe = UpNodeStatus.ProbeOk;
                    log.Info($"{r.Node.Name}: probe ok ({r.State.Local} → {r.State.Remote})");
                }
                else
                {
                    r.State.Probe = UpNodeStatus.ProbeFailed;
                    r.State.Error = result.Error;
                    log.Warn($"{r.Node.Name}: probe failed: {result.Error} (listener stays up, will retry per connection)");
                }
            })).ConfigureAwait(false);

            UpStatusStore.Save(status);
        }

        var failed = status.Nodes.Values.Count(s => s.State == UpNodeStatus.Failed);
        log.Info($"{running.Count} listening, {failed} failed. stop: veil down");

        // 3) Relay until cancelled.
        try
        {
            await Task.WhenAll(running.Select(r => RunOne(r.Node, r.Client, r.State, log)))
                .ConfigureAwait(false);
        }
        finally
        {
            Cleanup(pidPath);
        }

        return 0;
    }

    private static async Task RunOne(NodeConfig node, TunnelClient client, UpNodeStatus st, Log log)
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
            st.State = UpNodeStatus.Failed;
            st.Error = ex.Message;
            log.Error($"{node.Name}: listener stopped: {ex.Message}");
            UpStatusStore.Save(UpStatusStore.Current!);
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
}

internal sealed class UpNodeStatus
{
    public const string Listening = "listening";
    public const string Failed = "failed";

    public const string ProbeSkipped = "skipped";
    public const string ProbePending = "pending";
    public const string ProbeOk = "ok";
    public const string ProbeFailed = "failed";

    public string State { get; set; } = Failed;
    public bool Enabled { get; set; } = true;
    public string? Local { get; set; }
    public string? Remote { get; set; }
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

    public static UpStatus? Current { get; private set; }

    public static string Path()
        => System.IO.Path.Combine(ServiceManager.StateDir(), "veil-up.status.json");

    public static void Save(UpStatus status)
    {
        lock (Gate)
        {
            Current = status;
            status.UpdatedAt = DateTimeOffset.Now;
            var path = Path();
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(status, Opts));
            File.Move(tmp, path, overwrite: true);
        }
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

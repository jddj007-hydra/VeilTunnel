using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Veil.Client;

/// <summary>
/// <c>veil status [name] [--json]</c>: per-node view combining the live <c>veil up</c>
/// status file, legacy per-node daemons (<c>veil start name -d</c>) and local port state.
/// Never opens a connection to the tunnel port (that would create a real session).
/// </summary>
internal static class StatusCommand
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static int Run(CliState cli, ClientConfig cfg)
    {
        var filter = cli.Positionals.Count > 1 ? cli.Positionals[1] : null;
        if (filter is not null && !cfg.TryGet(filter, out _))
        {
            Console.Error.WriteLine($"error: unknown node '{filter}'. Known: {string.Join(", ", cfg.Names)}");
            return 2;
        }

        var live = UpStatusStore.TryLoadLive();
        var up = live?.BelongsTo(cfg.Path) == true ? live : null;
        if (live is not null && up is null)
            Console.Error.WriteLine("warning: veil up uses another configuration. Its node state is excluded.");
        // A live `veil up` whose status file is missing / unreadable (very early startup, or
        // the file was removed). Its listeners are ours, not "another process".
        var upPidOnly = live is null &&
                        ServiceManager.TryReadAlivePid(ServiceManager.PidPath(UpRunner.Key), out var upPid)
            ? upPid
            : (int?)null;
        var listening = ListeningPorts();
        var rows = new List<NodeRow>();

        foreach (var node in cfg.Ordered)
        {
            if (filter is not null && !node.Name.Equals(filter, StringComparison.OrdinalIgnoreCase))
                continue;
            rows.Add(Describe(node, cfg, up, upPidOnly, listening));
        }

        if (cli.Json)
        {
            var doc = new
            {
                config = cfg.Path,
                up = up is not null
                    ? new { pid = up.Pid, startedAt = (DateTimeOffset?)up.StartedAt, updatedAt = (DateTimeOffset?)up.UpdatedAt }
                    : upPidOnly is { } p
                        ? new { pid = p, startedAt = (DateTimeOffset?)null, updatedAt = (DateTimeOffset?)null }
                        : null,
                nodes = rows
            };
            Console.WriteLine(JsonSerializer.Serialize(doc, JsonOpts));
        }
        else
        {
            PrintTable(cfg, up, upPidOnly, rows);
        }

        if (filter is null)
            return 0;
        return rows[0].State is NodeRow.Listening or NodeRow.Running or NodeRow.Starting ? 0 : 3;
    }

    private static NodeRow Describe(NodeConfig node, ClientConfig cfg, UpStatus? up, int? upPidOnly, HashSet<int> listening)
    {
        var row = new NodeRow
        {
            Name = node.Name,
            Enabled = node.Enabled,
            Default = IsDefault(cfg, node.Name),
            Local = node.Local,
            Remote = node.Remote ?? "127.0.0.1:22",
            Site = node.Site,
            Server = node.Server,
            Token = ConfigStore.DescribeTokenSource(node)
        };

        int? port = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(node.Local))
                port = TunnelClient.ParseLocal(node.Local).port;
        }
        catch { /* leave null */ }

        if (up is not null && up.Nodes.TryGetValue(node.Name, out var st))
        {
            row.State = st.State switch
            {
                UpNodeStatus.Listening => NodeRow.Listening,
                UpNodeStatus.Pending => NodeRow.Starting,
                _ => NodeRow.Failed
            };
            row.Via = "up";
            row.Pid = up.Pid;
            row.Local = st.Local ?? row.Local;
            row.Probe = st.Probe;
            row.Error = st.Error;
            return row;
        }

        // Live `veil up` but no status file: a bound port is ours, don't call it busy.
        if (upPidOnly is { } upPid && port is not null && listening.Contains(port.Value))
        {
            row.State = NodeRow.Listening;
            row.Via = "up";
            row.Pid = upPid;
            row.Probe = UpNodeStatus.ProbeUnknown;
            return row;
        }

        if (ServiceManager.TryReadAlivePid(ServiceManager.PidPath(node.Name), out var pid) ||
            (row.Default && ServiceManager.TryReadAlivePid(ServiceManager.PidPath(null), out pid)))
        {
            row.State = NodeRow.Running;
            row.Via = "daemon";
            row.Pid = pid;
            return row;
        }

        if (port is not null && listening.Contains(port.Value))
        {
            row.State = NodeRow.PortBusy;
            row.Error = $"port {port} is in use by another process";
            return row;
        }

        row.State = NodeRow.Stopped;
        return row;
    }

    private static void PrintTable(ClientConfig cfg, UpStatus? up, int? upPidOnly, List<NodeRow> rows)
    {
        Console.WriteLine($"Config: {cfg.Path}");
        Console.WriteLine(up is not null
            ? $"Up:     pid={up.Pid} since {up.StartedAt:yyyy-MM-dd HH:mm:ss}"
            : upPidOnly is { } p
                ? $"Up:     pid={p} (no status file yet)"
                : "Up:     not running");
        Console.WriteLine();

        if (rows.Count == 0)
        {
            Console.WriteLine("  (no nodes)");
            return;
        }

        var nameW = Math.Max(4, rows.Max(r => r.Name.Length));
        var stateW = Math.Max(5, rows.Max(r => r.State.Length));
        var localW = Math.Max(5, rows.Max(r => (r.Local ?? "-").Length));

        foreach (var r in rows)
        {
            var mark = r.Default ? '*' : ' ';
            var flags = r.Enabled ? "" : " (disabled)";
            var extra = r.State switch
            {
                NodeRow.Listening => r.Probe switch
                {
                    UpNodeStatus.ProbeOk => "probe ok",
                    UpNodeStatus.ProbeFailed => $"probe failed: {r.Error}",
                    UpNodeStatus.ProbePending => "probing…",
                    _ => ""
                },
                NodeRow.Starting => "starting…",
                NodeRow.Running => $"pid {r.Pid} (veil start -d)",
                NodeRow.Failed or NodeRow.PortBusy => r.Error ?? "",
                _ => r.Token == "none" ? "no token" : r.Token == "file (missing)" ? "token file missing" : ""
            };

            var targetDisplay = string.IsNullOrWhiteSpace(r.Site) ? r.Remote : $"[{r.Site}] {r.Remote}";
            Console.WriteLine(
                $"  {mark} {r.Name.PadRight(nameW)}  {r.State.PadRight(stateW)}  {(r.Local ?? "-").PadRight(localW)} → {targetDisplay}{flags}  {extra}".TrimEnd());
        }
    }

    private static HashSet<int> ListeningPorts()
    {
        try
        {
            return IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpListeners()
                .Select(e => e.Port)
                .ToHashSet();
        }
        catch
        {
            return [];
        }
    }

    private static bool IsDefault(ClientConfig cfg, string name)
    {
        if (!string.IsNullOrWhiteSpace(cfg.DefaultNode))
            return cfg.DefaultNode.Equals(name, StringComparison.OrdinalIgnoreCase);
        return cfg.Nodes.Count == 1;
    }

    private sealed class NodeRow
    {
        public const string Listening = "listening";
        public const string Starting = "starting";
        public const string Running = "running";
        public const string Failed = "failed";
        public const string PortBusy = "port-busy";
        public const string Stopped = "stopped";

        public string Name { get; set; } = "";
        public string State { get; set; } = Stopped;
        public bool Enabled { get; set; }
        public bool Default { get; set; }
        public string? Via { get; set; }
        public int? Pid { get; set; }
        public string? Local { get; set; }
        public string? Remote { get; set; }
        public string? Site { get; set; }
        public string? Server { get; set; }
        public string Token { get; set; } = "none";
        public string? Probe { get; set; }
        public string? Error { get; set; }
    }
}

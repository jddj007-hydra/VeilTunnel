using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Veil.Client;

internal sealed class ClientConfig
{
    public string Path { get; init; } = "";
    public string? DefaultNode { get; init; }
    public IReadOnlyDictionary<string, NodeConfig> Nodes { get; init; } =
        new Dictionary<string, NodeConfig>(StringComparer.OrdinalIgnoreCase);

    public IEnumerable<string> Names => Nodes.Keys.OrderBy(n => n, StringComparer.OrdinalIgnoreCase);

    public IEnumerable<NodeConfig> Ordered =>
        Nodes.Values.OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase);

    public bool TryGet(string name, out NodeConfig node) => Nodes.TryGetValue(name, out node!);

    /// <summary>
    /// Nodes selected for <c>veil up</c>: the explicitly named ones (even if disabled),
    /// or every node with <c>enabled != false</c> when no names are given.
    /// </summary>
    public IReadOnlyList<NodeConfig> SelectForUp(IReadOnlyList<string> names)
    {
        if (names.Count == 0)
            return Ordered.Where(n => n.Enabled).ToList();

        var list = new List<NodeConfig>();
        foreach (var name in names)
        {
            var node = Resolve(name);
            if (!list.Contains(node))
                list.Add(node);
        }

        return list;
    }

    public NodeConfig Resolve(string? name)
    {
        if (!string.IsNullOrWhiteSpace(name))
        {
            if (Nodes.TryGetValue(name, out var named))
                return named;
            var known = Nodes.Count == 0 ? "(none)" : string.Join(", ", Names);
            throw new ArgumentException($"Unknown node '{name}'. Known: {known}");
        }

        if (!string.IsNullOrWhiteSpace(DefaultNode))
        {
            if (Nodes.TryGetValue(DefaultNode, out var def))
                return def;
            throw new ArgumentException($"Default node '{DefaultNode}' is not defined in {Path}");
        }

        if (Nodes.Count == 1)
            return Nodes.Values.First();

        if (Nodes.Count == 0)
            throw new ArgumentException($"No nodes defined in {Path}");

        throw new ArgumentException(
            $"No default node set in {Path}. Pass a name or set \"default\". Known: {string.Join(", ", Names)}");
    }
}

internal sealed class NodeConfig
{
    public required string Name { get; init; }
    public bool Enabled { get; init; } = true;
    public string? Server { get; init; }

    /// <summary>Target site ID on Veil.Relay (Mode D). Empty = Direct mode.</summary>
    public string? Site { get; init; }

    /// <summary>Optional principal name for Veil.Relay (Mode D).</summary>
    public string? User { get; init; }

    /// <summary>Inline token (env-expanded). Not resolved from <see cref="TokenFile"/> until start.</summary>
    public string? Token { get; init; }

    /// <summary>Path to a file holding the token; read lazily by <see cref="ConfigStore.ResolveToken"/>.</summary>
    public string? TokenFile { get; init; }

    /// <summary>Optional Zero-Trust E2E token shared directly with Veil.Agent (Mode D).</summary>
    public string? E2eToken { get; init; }

    /// <summary>Optional file holding the E2E token; read lazily.</summary>
    public string? E2eTokenFile { get; init; }

    public string? ConnectionMode { get; init; }
    public string[] AdditionalRelays { get; init; } = [];
    public Core.VeilNetOptions? VeilNet { get; init; }
    public bool QuicIpv6 { get; init; }
    public int ProbeIntervalSeconds { get; init; }
    public string[] QuicAddresses { get; init; } = [];
    public string? QuicAddress { get; init; }
    public string? QuicStun { get; init; }
    public string? QuicStunCompare { get; init; }
    public string? Local { get; init; }
    public string? Remote { get; init; }
    public bool? Reconnect { get; init; }
    public double? ReconnectDelay { get; init; }
    public double? ConnectTimeout { get; init; }
    public int? BufferSize { get; init; }
    public bool? Insecure { get; init; }
    public string? Padding { get; init; }
    public string? StreamContentType { get; init; }
    public Dictionary<string, string>? CustomHeaders { get; init; }
    public bool? Verbose { get; init; }
    public bool? Quiet { get; init; }
}

internal static class ConfigStore
{
    private static readonly Regex EnvVar = new(
        @"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
        RegexOptions.Compiled);

    private static readonly JsonDocumentOptions JsonOpts = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    public static string DefaultPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "veil", "config.json");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (string.IsNullOrWhiteSpace(xdg))
            xdg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return Path.Combine(xdg, "veil", "config.json");
    }

    public static IEnumerable<string> CandidatePaths()
    {
        var env = Environment.GetEnvironmentVariable("VEIL_CONFIG");
        if (!string.IsNullOrWhiteSpace(env))
            yield return ExpandHome(env);

        yield return Path.Combine(Environment.CurrentDirectory, "veil.json");
        yield return Path.Combine(Environment.CurrentDirectory, "veil.config.json");
        yield return DefaultPath();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return Path.Combine(home, ".veil", "config.json");
        yield return Path.Combine(home, ".veil.json");
    }

    public static string? FindExisting(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
            return ExpandHome(explicitPath);

        var env = Environment.GetEnvironmentVariable("VEIL_CONFIG");
        if (!string.IsNullOrWhiteSpace(env))
            return ExpandHome(env);

        foreach (var p in CandidatePaths())
        {
            if (File.Exists(p))
                return p;
        }

        return null;
    }

    public static ClientConfig Load(string path)
    {
        path = Path.GetFullPath(ExpandHome(path));
        if (!File.Exists(path))
            throw new ArgumentException($"Config not found: {path}");

        WarnIfWorldReadable(path);

        JsonDocument doc;
        try
        {
            using var stream = File.OpenRead(path);
            doc = JsonDocument.Parse(stream, JsonOpts);
        }
        catch (JsonException ex)
        {
            throw new ArgumentException($"Invalid JSON in {path}: {ex.Message}");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                throw new ArgumentException($"Config root must be an object: {path}");

            var root = doc.RootElement;
            var defaults = root.TryGetProperty("defaults", out var d) && d.ValueKind == JsonValueKind.Object
                ? ParseNode("__defaults", d, fallback: null)
                : null;

            var nodes = new Dictionary<string, NodeConfig>(StringComparer.OrdinalIgnoreCase);
            string? markedDefault = null;

            if (root.TryGetProperty("nodes", out var nodesEl))
            {
                if (nodesEl.ValueKind == JsonValueKind.Object)
                {
                    foreach (var p in nodesEl.EnumerateObject())
                    {
                        if (p.Value.ValueKind != JsonValueKind.Object)
                            throw new ArgumentException($"Node '{p.Name}' must be an object in {path}");
                        var node = ParseNode(p.Name, p.Value, defaults);
                        nodes[node.Name] = node;
                        if (IsTruthy(p.Value, "default"))
                            markedDefault ??= node.Name;
                    }
                }
                else if (nodesEl.ValueKind == JsonValueKind.Array)
                {
                    var i = 0;
                    foreach (var item in nodesEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.Object)
                            throw new ArgumentException($"nodes[{i}] must be an object in {path}");
                        var name = ReadString(item, "name") ?? $"node{i}";
                        var node = ParseNode(name, item, defaults);
                        nodes[node.Name] = node;
                        if (IsTruthy(item, "default"))
                            markedDefault ??= node.Name;
                        i++;
                    }
                }
                else
                {
                    throw new ArgumentException($"\"nodes\" must be an object or array in {path}");
                }
            }

            var defaultName =
                ReadString(root, "default") ??
                ReadString(root, "defaultNode") ??
                ReadString(root, "default_node") ??
                markedDefault;

            return new ClientConfig
            {
                Path = path,
                DefaultNode = defaultName,
                Nodes = nodes
            };
        }
    }

    public static string WriteExample(string path, bool overwrite)
    {
        path = ExpandHome(path);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        if (File.Exists(path) && !overwrite)
            throw new ArgumentException($"Config already exists: {path} (use --force to overwrite)");

        File.WriteAllText(path, ExampleJson(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        TryRestrictPermissions(path);
        return path;
    }

    public static string ExampleJson() =>
        """
        {
          "default": "home",
          "defaults": {
            "remote": "127.0.0.1:22",
            "reconnect": true
          },
          "nodes": {
            "home": {
              "server": "wss://home.example.com/api/v1/stream",
              "token": "${VEIL_TOKEN_HOME}",
              "local": 2222
            },
            "office": {
              "server": "wss://office.example.com/api/v1/stream",
              "token": "change-me",
              "local": 2223,
              "enabled": false
            }
          }
        }
        """;

    public static ClientOptions ToOptions(NodeConfig? node, CliState cli, string defaultRemote = "127.0.0.1:22")
    {
        var server = FirstNonEmpty(cli.Server, node?.Server);
        var site = FirstNonEmpty(cli.Site, node?.Site);
        var user = FirstNonEmpty(cli.User, node?.User);
        var token = FirstNonEmpty(cli.Token, ResolveToken(node));
        var e2eToken = FirstNonEmpty(cli.E2eToken, ResolveE2eToken(node)) ?? string.Empty;
        var local = FirstNonEmpty(cli.Local, node?.Local);
        var remote = FirstNonEmpty(cli.Remote, node?.Remote, defaultRemote)!;

        var reconnect = cli.Reconnect ?? node?.Reconnect ?? true;
        var reconnectSec = cli.ReconnectDelay ?? node?.ReconnectDelay ?? 3;
        var connectTimeoutSec = cli.ConnectTimeout ?? node?.ConnectTimeout ?? 15;
        var buffer = cli.BufferSize ?? node?.BufferSize ?? 16 * 1024;
        var insecure = cli.Insecure ?? node?.Insecure ?? false;

        var level = cli.LogLevel ??
                    (node?.Verbose == true ? LogLevel.Debug :
                     node?.Quiet == true ? LogLevel.Warn :
                     LogLevel.Info);

        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("--server is required (or set nodes.<name>.server in config)");
        if (Core.TargetMatcher.IsNetwork(remote)) local = node?.VeilNet?.Interface;
        if (string.IsNullOrWhiteSpace(local))
            throw new ArgumentException("--local is required (or set nodes.<name>.local in config)");
        if (string.IsNullOrWhiteSpace(token))
            throw new ArgumentException("--token is required (or set nodes.<name>.token / tokenFile in config)");

        if (!Uri.TryCreate(server, UriKind.Absolute, out var uri) ||
            (uri.Scheme is not ("ws" or "wss") &&
             !Core.RelayPolicy.IsHttpStream(uri) &&
             (string.IsNullOrWhiteSpace(site) || !Core.RelayPolicy.IsNative(uri))))
        {
            throw new ArgumentException("--server requires ws/wss/h2/h3/https, or tcp/tls/quic with a relay site");
        }

        return new ClientOptions
        {
            Server = uri,
            AdditionalRelays = cli.Server == null ? node?.AdditionalRelays ?? [] : [],
            Site = site,
            User = user,
            Token = token,
            VeilNet = node?.VeilNet,
            Mode = RoutePlanner.Parse(node?.ConnectionMode),
            QuicIpv6 = node?.QuicIpv6 ?? false,
            QuicAddresses = node?.QuicAddresses ?? [],
            ProbeIntervalSeconds = node?.ProbeIntervalSeconds ?? 0,
            QuicAddress = node?.QuicAddress,
            QuicStun = node?.QuicStun,
            QuicStunCompare = node?.QuicStunCompare,
            E2eToken = e2eToken,
            Local = local,
            Remote = remote,
            Reconnect = reconnect,
            ReconnectDelay = TimeSpan.FromSeconds(reconnectSec),
            ConnectTimeout = TimeSpan.FromSeconds(connectTimeoutSec),
            BufferSize = buffer,
            Insecure = insecure,
            Padding = Core.TrafficProfile.ParsePadding(node?.Padding),
            StreamContentType = string.IsNullOrWhiteSpace(node?.StreamContentType)
                ? Core.TrafficProfile.DefaultContentType
                : node!.StreamContentType!.Trim(),
            CustomHeaders = node?.CustomHeaders,
            LogLevel = level,
            Node = node?.Name
        };
    }

    /// <summary>
    /// Resolve the effective token for a node: inline value first, else the contents of
    /// <c>tokenFile</c>. Deferred to start time so a missing file only breaks that node.
    /// </summary>
    public static string? ResolveToken(NodeConfig? node)
    {
        if (node is null)
            return null;
        if (!string.IsNullOrWhiteSpace(node.Token))
            return node.Token;
        if (string.IsNullOrWhiteSpace(node.TokenFile))
            return null;

        var tf = ExpandHome(ExpandEnv(node.TokenFile) ?? node.TokenFile);
        if (!File.Exists(tf))
            throw new ArgumentException($"tokenFile not found for node '{node.Name}': {tf}");
        return File.ReadAllText(tf).Trim();
    }

    public static string? ResolveE2eToken(NodeConfig? node)
    {
        if (node is null)
            return null;
        if (!string.IsNullOrWhiteSpace(node.E2eToken))
            return node.E2eToken;
        if (string.IsNullOrWhiteSpace(node.E2eTokenFile))
            return null;

        var tf = ExpandHome(ExpandEnv(node.E2eTokenFile) ?? node.E2eTokenFile);
        if (!File.Exists(tf))
            throw new ArgumentException($"e2eTokenFile not found for node '{node.Name}': {tf}");
        return File.ReadAllText(tf).Trim();
    }

    /// <summary>Where the token comes from, for display. Never returns the secret.</summary>
    public static string DescribeTokenSource(NodeConfig node)
    {
        if (!string.IsNullOrWhiteSpace(node.Token))
            return "inline";
        if (!string.IsNullOrWhiteSpace(node.TokenFile))
        {
            var tf = ExpandHome(ExpandEnv(node.TokenFile) ?? node.TokenFile);
            return File.Exists(tf) ? "file" : "file (missing)";
        }

        return "none";
    }

    private static NodeConfig ParseNode(string name, JsonElement obj, NodeConfig? fallback)
    {
        var token = ExpandEnv(ReadString(obj, "token"));
        var tokenFile = ReadString(obj, "tokenFile") ?? ReadString(obj, "token_file");
        var e2eToken = ExpandEnv(ReadString(obj, "e2eToken") ?? ReadString(obj, "e2e_token"));
        var e2eTokenFile = ReadString(obj, "e2eTokenFile") ?? ReadString(obj, "e2e_token_file");

        var server = ExpandEnv(ReadString(obj, "server"));
        var site = ExpandEnv(ReadString(obj, "site"));
        var user = ExpandEnv(ReadString(obj, "user"));
        var local = ReadLocal(obj) ?? fallback?.Local;
        var remote = ExpandEnv(ReadString(obj, "remote")) ?? fallback?.Remote;

        // A node's own token/tokenFile pair wins as a unit; otherwise inherit both from defaults.
        var ownToken = !string.IsNullOrWhiteSpace(token) || !string.IsNullOrWhiteSpace(tokenFile);
        var ownE2eToken = !string.IsNullOrWhiteSpace(e2eToken) || !string.IsNullOrWhiteSpace(e2eTokenFile);

        return new NodeConfig
        {
            Name = name,
            Enabled = ReadBool(obj, "enabled") ?? fallback?.Enabled ?? true,
            Server = server ?? fallback?.Server,
            Site = site ?? fallback?.Site,
            User = user ?? fallback?.User,
            Token = ownToken ? token : fallback?.Token,
            TokenFile = ownToken ? tokenFile : fallback?.TokenFile,
            AdditionalRelays = obj.TryGetProperty("additionalRelays", out var relays)
                ? relays.Deserialize<string[]>() ?? [] : [],
            VeilNet = obj.TryGetProperty("veilNet", out var net) ?
                net.Deserialize<Core.VeilNetOptions>(new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) : null,
            ConnectionMode = ReadString(obj, "connectionMode") ?? fallback?.ConnectionMode,
            QuicIpv6 = ReadBool(obj, "quicIpv6") == true,
            QuicAddresses = obj.TryGetProperty("quicAddresses", out var candidates)
                ? candidates.Deserialize<string[]>() ?? [] : [],
            ProbeIntervalSeconds = ReadInt(obj, "probeIntervalSeconds") ?? 0,
            QuicAddress = ReadString(obj, "quicAddress"),
            QuicStun = ReadString(obj, "quicStun"),
            QuicStunCompare = ReadString(obj, "quicStunCompare"),
            E2eToken = ownE2eToken ? e2eToken : fallback?.E2eToken,
            E2eTokenFile = ownE2eToken ? e2eTokenFile : fallback?.E2eTokenFile,
            Local = local,
            Remote = remote,
            Reconnect = ReadBool(obj, "reconnect") ?? fallback?.Reconnect,
            ReconnectDelay = ReadDouble(obj, "reconnectDelay", "reconnect_delay") ?? fallback?.ReconnectDelay,
            ConnectTimeout = ReadDouble(obj, "connectTimeout", "connect_timeout") ?? fallback?.ConnectTimeout,
            BufferSize = ReadInt(obj, "buffer", "bufferSize", "buffer_size") ?? fallback?.BufferSize,
            Insecure = ReadBool(obj, "insecure") ?? fallback?.Insecure,
            Padding = ReadString(obj, "padding") ?? fallback?.Padding,
            StreamContentType = ReadString(obj, "streamContentType") ?? fallback?.StreamContentType,
            CustomHeaders = TryGetIgnoreCase(obj, out var hdrEl, "customHeaders") && hdrEl.ValueKind == JsonValueKind.Object
                ? hdrEl.Deserialize<Dictionary<string, string>>()
                : fallback?.CustomHeaders,
            Verbose = ReadBool(obj, "verbose") ?? fallback?.Verbose,
            Quiet = ReadBool(obj, "quiet") ?? fallback?.Quiet
        };
    }

    private static string? ReadLocal(JsonElement obj)
    {
        if (!TryGetIgnoreCase(obj, out var el, "local"))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.Number => el.TryGetInt64(out var n) ? n.ToString() : el.GetRawText(),
            JsonValueKind.String => ExpandEnv(el.GetString()),
            JsonValueKind.Null => null,
            _ => throw new ArgumentException($"\"local\" must be a port number or host:port string")
        };
    }

    private static string? ReadString(JsonElement obj, string name)
    {
        if (!TryGetIgnoreCase(obj, out var el, name))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Number => el.GetRawText(),
            JsonValueKind.Null => null,
            _ => el.ToString()
        };
    }

    private static bool? ReadBool(JsonElement obj, params string[] names)
    {
        if (!TryGetIgnoreCase(obj, out var el, names))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String when bool.TryParse(el.GetString(), out var b) => b,
            _ => null
        };
    }

    private static double? ReadDouble(JsonElement obj, params string[] names)
    {
        if (!TryGetIgnoreCase(obj, out var el, names))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.Number => el.GetDouble(),
            JsonValueKind.String when double.TryParse(el.GetString(), out var d) => d,
            _ => null
        };
    }

    private static int? ReadInt(JsonElement obj, params string[] names)
    {
        if (!TryGetIgnoreCase(obj, out var el, names))
            return null;
        return el.ValueKind switch
        {
            JsonValueKind.Number when el.TryGetInt32(out var n) => n,
            JsonValueKind.String when int.TryParse(el.GetString(), out var n) => n,
            _ => null
        };
    }

    private static bool IsTruthy(JsonElement obj, string name)
        => ReadBool(obj, name) == true;

    private static bool TryGetIgnoreCase(JsonElement obj, out JsonElement value, params string[] names)
    {
        foreach (var p in obj.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    value = p.Value;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }

    private static string? FirstNonEmpty(params string?[] values)
    {
        foreach (var v in values)
        {
            if (!string.IsNullOrWhiteSpace(v))
                return v;
        }

        return null;
    }

    internal static string ExpandHome(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return path;
        if (path == "~")
            return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (path.StartsWith("~/") || path.StartsWith("~\\"))
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), path[2..]);
        return path;
    }

    internal static string? ExpandEnv(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return value;
        return EnvVar.Replace(value, m =>
        {
            var name = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
            return Environment.GetEnvironmentVariable(name) ?? "";
        });
    }

    private static void WarnIfWorldReadable(string path)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;
        try
        {
            var mode = File.GetUnixFileMode(path);
            if (mode.HasFlag(UnixFileMode.OtherRead) || mode.HasFlag(UnixFileMode.GroupRead))
            {
                Console.Error.WriteLine(
                    $"warn: {path} is group/world-readable; run: chmod 600 \"{path}\"");
            }
        }
        catch
        {
            // ignore
        }
    }

    private static void TryRestrictPermissions(string path)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;
        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // ignore
        }
    }
}

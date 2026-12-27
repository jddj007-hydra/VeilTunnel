using System.ServiceProcess;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Veil.Agent;

if (Veil.Core.GatewayCheck.TryRun(args, ReadNetworkPlans) is int diagnostic) return diagnostic;

static Veil.Core.VeilNetOptions[] ReadNetworkPlans(string configFile)
{
    var config = new ConfigurationBuilder().AddJsonFile(Path.GetFullPath(configFile))
        .AddEnvironmentVariables().Build();
    var opts = config.GetSection(AgentOptions.SectionName).Get<AgentOptions>();
    if (opts == null || !opts.Enabled || opts.Insecure ||
        !AgentWorker.ValidateOptions(opts, out var relay, out var token, out _))
        throw new ArgumentException();
    Veil.Core.GatewayCheck.CheckSettings(relay!, opts.AdditionalRelays, opts.QuicStun,
        [token, opts.E2eToken, .. opts.NetworkPeers.Select(p => p.E2eToken)]);
    if (opts.NetworkPeers.Length != 0) return opts.NetworkPeers.Select(p => p.VeilNet!).ToArray();
    if (opts.VeilNet == null || string.IsNullOrWhiteSpace(opts.E2eToken) ||
        !opts.EffectiveAllowedTargets.Any(Veil.Core.TargetMatcher.ValidNetwork))
        throw new ArgumentException();
    return [opts.VeilNet];
}

if (args is ["wg-status", var device])
{
    try
    {
        var peers = await Veil.Mesh.WireGuard.ReadAsync(device, CancellationToken.None);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var (peer, index) in peers.Values.Select((p, i) => (p, i)))
            Console.WriteLine($"peer={index + 1} family={peer.Endpoint?.AddressFamily} handshake={peer.Handshake} state={peer.State(now)}");
        return 0;
    }
    catch (Exception e)
    {
        Console.Error.WriteLine($"Cannot read WireGuard status ({e.GetType().Name}). Check interface and permissions.");
        return 1;
    }
}
if (args.FirstOrDefault() == "wg-status") return 2;

// Extract --config / --windows-service before passing remaining args to Generic Host.
string? explicitConfig = null;
var forceWindowsService = false;
var hostArgs = new List<string>(args.Length);
for (var i = 0; i < args.Length; i++)
{
    if ((args[i] is "--config" or "-c") && i + 1 < args.Length)
    {
        explicitConfig = args[++i];
        continue;
    }

    if (args[i].Equals("--windows-service", StringComparison.OrdinalIgnoreCase))
    {
        forceWindowsService = true;
        continue;
    }

    if (args[i] is "-h" or "--help")
    {
        Console.WriteLine(
"""
Veil.Agent — Mode D customer-side reverse tunnel agent

Runs as an independent Windows Service, Linux systemd service, or console app.
Dials outbound to Veil.Relay over ws://, wss://, tcp://, tls:// or quic:// (no public IP required on this host).

Usage:
  veil-agent net-check --config PATH
  veil-agent net-status --config PATH
  veil-agent wg-status wg0  (Linux, read-only)
  veil-agent [--config /path/to/agent.json]
  veil-agent --VeilAgent:RelayUrl=wss://relay.example.com/api/v1/stream \
             --VeilAgent:SiteId=site-01 --VeilAgent:Token=SECRET

Config:
  Loads appsettings.json from the executable directory by default (with hot-reload).
  Overrides via --config <file>, environment variables (VeilAgent__*), or CLI args.
""");
        return 0;
    }

    hostArgs.Add(args[i]);
}

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = hostArgs.ToArray(),
    ContentRootPath = AppContext.BaseDirectory
});

if (!string.IsNullOrWhiteSpace(explicitConfig))
{
    var fullPath = Path.GetFullPath(explicitConfig);
    // Replace default appsettings.json so explicit --config never inherits sample targets/tokens.
    builder.Configuration.Sources.Clear();
    builder.Configuration
        .AddJsonFile(fullPath, optional: false, reloadOnChange: true)
        .AddEnvironmentVariables()
        .AddCommandLine(hostArgs.ToArray());
}

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.SectionName));
builder.Services.AddHostedService<AgentWorker>();

builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-dd HH:mm:ss ";
});

using var host = builder.Build();

if (OperatingSystem.IsWindows() && (forceWindowsService || !Environment.UserInteractive))
{
    ServiceBase.Run(new VeilWindowsService(host, "VeilAgent"));
    return 0;
}

await host.RunAsync().ConfigureAwait(false);
return 0;

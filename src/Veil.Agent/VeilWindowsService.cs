using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting;

namespace Veil.Agent;

/// <summary>
/// Lightweight Windows Service Control Manager (SCM) adapter for Generic Host.
/// Keeps Veil.Agent on net8.0 with minimal dependencies while supporting native
/// boot-time Windows Service startup, stop, and OS shutdown notifications.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class VeilWindowsService : ServiceBase
{
    private readonly IHost _host;

    public VeilWindowsService(IHost host, string serviceName)
    {
        _host = host;
        ServiceName = serviceName;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        _host.StartAsync().GetAwaiter().GetResult();
    }

    protected override void OnStop()
    {
        _host.StopAsync(TimeSpan.FromSeconds(15)).GetAwaiter().GetResult();
    }

    protected override void OnShutdown()
    {
        _host.StopAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
    }
}

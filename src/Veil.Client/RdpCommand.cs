using System.Diagnostics;
using System.Net.Sockets;

namespace Veil.Client;

/// <summary>
/// <c>veil rdp [node]</c>: customer-friendly one-command Remote Desktop launcher.
/// Opens the local tunnel (or reuses an active <c>veil up</c> listener), runs a live probe
/// so offline/auth errors surface immediately, and launches <c>mstsc.exe</c> on Windows.
/// </summary>
internal static class RdpCommand
{
    public static async Task<int> RunAsync(CliState cli, ClientConfig? cfg)
    {
        NodeConfig? node = null;
        if (cfg is not null)
            node = cfg.Resolve(cli.Node);

        var opt = ConfigStore.ToOptions(node, cli, defaultRemote: "127.0.0.1:3389");
        var log = new Log(opt.LogLevel, node?.Name ?? "rdp");
        var client = new TunnelClient(opt, log);

        if (CanReuseListener(UpStatusStore.TryLoadLive(), cfg?.Path, opt, cli))
        {
            if (!cli.NoProbe)
            {
                Console.WriteLine("Checking remote host connectivity…");
                var probe = await client.ProbeAsync(AppShutdown.Token).ConfigureAwait(false);
                if (!probe.Ok)
                {
                    Console.Error.WriteLine($"error: tunnel probe failed: {probe.Error}");
                    return 1;
                }
            }

            var (host, port) = TunnelClient.ParseLocal(opt.Local);
            var connectHost = host is "0.0.0.0" or "*" ? "127.0.0.1" : host;
            var target = $"{connectHost}:{port}";
            Console.WriteLine($"Using active veil up listener on {target}");
            LaunchRdpOrPrint(target, wait: false);
            return 0;
        }

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            log.Info("shutting down…");
            AppShutdown.Request();
        };

        System.Net.IPEndPoint bound;
        try
        {
            bound = client.Listen();
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            Console.Error.WriteLine($"error: local port already in use ({opt.Local}). Specify another port with -l <port>.");
            return 1;
        }

        var localHost = bound.Address.Equals(System.Net.IPAddress.Any) ? "127.0.0.1" : bound.Address.ToString();
        var rdpAddr = $"{localHost}:{bound.Port}";

        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(AppShutdown.Token);
        var runTask = client.RunAsync(runCts.Token);

        try
        {
            if (!cli.NoProbe)
            {
                var siteLabel = opt.IsRelayMode ? $"[{opt.Site}] " : "";
                Console.WriteLine($"Checking {siteLabel}{opt.Remote} …");
                var probe = await client.ProbeAsync(runCts.Token).ConfigureAwait(false);
                if (!probe.Ok)
                {
                    Console.Error.WriteLine($"error: {probe.Error}");
                    runCts.Cancel();
                    await IgnoreAsync(runTask).ConfigureAwait(false);
                    return 1;
                }
            }

            Console.WriteLine($"Tunnel ready: {rdpAddr} → {(opt.IsRelayMode ? $"[{opt.Site}] " : "")}{opt.Remote}");

            if (OperatingSystem.IsWindows())
            {
                var proc = LaunchRdpOrPrint(rdpAddr, wait: false);
                if (proc is not null && !cli.KeepOpen)
                {
                    Console.WriteLine("Remote Desktop (mstsc) launched. Close RDP window or press Ctrl+C to stop the tunnel.");
                    try
                    {
                        await proc.WaitForExitAsync(runCts.Token).ConfigureAwait(false);
                        // Brief grace wait in case an active TCP session is still draining or reconnecting.
                        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
                        while (!runCts.IsCancellationRequested &&
                               client.ActiveConnections > 0 &&
                               DateTimeOffset.UtcNow < deadline)
                        {
                            await Task.Delay(250, runCts.Token).ConfigureAwait(false);
                        }
                    }
                    catch (OperationCanceledException) { }
                    finally
                    {
                        proc.Dispose();
                    }

                    runCts.Cancel();
                    await IgnoreAsync(runTask).ConfigureAwait(false);
                    return 0;
                }
            }
            else
            {
                LaunchRdpOrPrint(rdpAddr, wait: false);
            }

            await runTask.ConfigureAwait(false);
            return 0;
        }
        finally
        {
            runCts.Cancel();
            await IgnoreAsync(runTask).ConfigureAwait(false);
        }
    }

    internal static bool CanReuseListener(UpStatus? up, string? configPath, ClientOptions opt, CliState cli)
    {
        // A successful probe uses this invocation's options. The running listener may
        // have another destination, even with the same node name and local port.
        if (up is null || !up.BelongsTo(configPath) || opt.Node is null ||
            !up.Nodes.TryGetValue(opt.Node, out var active) || active.State != UpNodeStatus.Listening ||
            active.Remote != opt.Remote || active.Server != opt.Server.OriginalString || active.Site != opt.Site)
            return false;

        // Never store credentials in the status file to compare overrides.
        if (cli.User is not null || cli.Token is not null || cli.E2eToken is not null || cli.Insecure.HasValue)
            return false;

        var endpoint = TunnelClient.TcpBindEndpoint(opt.Local);
        return endpoint.Port != 0 && active.Local == $"{endpoint.Address}:{endpoint.Port}";
    }

    private static Process? LaunchRdpOrPrint(string rdpAddr, bool wait)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine($"Connect with your RDP client: {rdpAddr} (e.g. xfreerdp /v:{rdpAddr})");
            Console.WriteLine("Press Ctrl+C to stop the tunnel.");
            return null;
        }

        try
        {
            var psi = new ProcessStartInfo("mstsc.exe")
            {
                UseShellExecute = false
            };
            psi.ArgumentList.Add($"/v:{rdpAddr}");
            var proc = Process.Start(psi);
            if (wait && proc is not null)
                proc.WaitForExit();
            return proc;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"warn: could not start mstsc.exe ({ex.Message}); connect manually to {rdpAddr}");
            return null;
        }
    }

    private static async Task IgnoreAsync(Task t)
    {
        try { await t.ConfigureAwait(false); }
        catch { /* expected */ }
    }
}

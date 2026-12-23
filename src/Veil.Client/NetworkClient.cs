using System.Diagnostics;
using Veil.Client.Core;

namespace Veil.Client;

internal sealed partial class TunnelClient
{
    private readonly VeilNetPlan? _network;

    private async Task RunNetworkAsync(CancellationToken ct)
    {
        var recovery = new NetworkRecovery(_opt.ReconnectDelay);
        while (!ct.IsCancellationRequested)
        {
            long started = 0;
            bool upgrade = false;
            try
            {
                await using var owner = new OutboundLink(_opt.Insecure);
                await using var path = new QuicPath();
                using var setup = CancellationTokenSource.CreateLinkedTokenSource(ct);
                setup.CancelAfter(TimeSpan.FromSeconds(Math.Max(30, 2 * _opt.ConnectTimeout.TotalSeconds)));
                var link = await owner.ConnectAsync(_opt.Server, setup.Token);
                var result = await EstablishTunnelAsync(link, setup.Token, path);
                if (!result.Ok) throw new IOException(result.Error);
                using var crypto = result.Crypto!;
                var active = result.Network ?? throw new IOException("Missing accepted VeilNet plan");
                using var device = await active.OpenAsync(setup.Token);
                started = Stopwatch.GetTimestamp();
                _log.Info($"VeilNet {_opt.VeilNet!.Interface} active via {PacketPump.Mode(path)} MTU={active.Mtu}");
                using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var run = PacketPump.RunAsync(device, active, link, path, crypto, session.Token, _log.Info);
                var recover = _routes.Background && path.Data == null && _opt.Reconnect &&
                    _opt.Mode != RouteMode.PreferRelay;
                var monitor = recover ? WatchUpgradeAsync(recovery, session.Token) : Task.FromResult(false);
                try
                {
                    if (recover && await Task.WhenAny(run, monitor) == monitor)
                    {
                        upgrade = await monitor;
                        if (upgrade) _log.Info("VeilNet direct path confirmed twice, reopening session");
                    }
                    else await run;
                }
                finally
                {
                    // A relay disconnect must interrupt any outstanding probe immediately.
                    session.Cancel();
                    try { await monitor; }
                    catch (OperationCanceledException) when (session.IsCancellationRequested) { }
                    finally { await run; }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) when (_opt.Reconnect && !ct.IsCancellationRequested)
            {
                _log.Warn($"VeilNet disconnected: {Root(ex).Message}");
            }
            if (!_opt.Reconnect || ct.IsCancellationRequested) break;
            var uptime = started == 0 ? TimeSpan.Zero : Stopwatch.GetElapsedTime(started);
            var delay = recovery.NextDelay(uptime, upgrade, Random.Shared.NextDouble());
            _log.Info($"VeilNet reconnect in {delay.TotalSeconds:0.##}s");
            await Task.Delay(delay, ct);
        }
    }

    private async Task<bool> WatchUpgradeAsync(NetworkRecovery recovery, CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(Math.Clamp(_opt.ProbeIntervalSeconds, 10, 3600));
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(delay, ct);
            var candidate = _routes.Current;
            var success = await CheckUpgradeAsync(ct);
            if (recovery.Observe(candidate, success)) return true;
        }
        return false;
    }

    private async Task<bool> CheckUpgradeAsync(CancellationToken ct)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(15));
            await using var owner = new OutboundLink(_opt.Insecure);
            await using var path = new QuicPath();
            var link = await owner.ConnectAsync(_opt.Server, budget.Token);
            var result = await EstablishTunnelAsync(link, budget.Token, path, probe: true);
            result.Crypto?.Dispose();
            return result.Ok && path.Data != null;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _log.Debug($"VeilNet path probe: {Root(ex).Message}");
            return false;
        }
    }
}

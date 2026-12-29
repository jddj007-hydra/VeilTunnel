using System.Diagnostics;
using Veil.Client.Core;

namespace Veil.Client;

internal sealed partial class TunnelClient
{
    private readonly VeilNetPlan? _network;
    private readonly RelayPool? _pool;

    private async Task RunNetworkAsync(CancellationToken ct)
    {
        using var slot = new DeviceSlot();
        var hold = TimeSpan.FromSeconds(_opt.VeilNet!.InterfaceHoldSeconds);
        var recovery = new NetworkRecovery(_opt.ReconnectDelay);
        while (!ct.IsCancellationRequested)
        {
            long started = 0;
            bool upgrade = false, selected = false;
            var relay = _opt.Server;
            try
            {
                if (_pool != null)
                {
                    relay = await _pool.SelectAsync(MeasureAsync, _log.Info, ct);
                    selected = true;
                    _log.Info($"VeilNet selected relay={relay.Authority}");
                }
                await using var owner = NewOutboundLink();
                await using var path = new QuicPath();
                using var setup = CancellationTokenSource.CreateLinkedTokenSource(ct);
                setup.CancelAfter(TimeSpan.FromSeconds(Math.Max(30, 2 * _opt.ConnectTimeout.TotalSeconds)));
                var link = await owner.ConnectAsync(relay, setup.Token);
                var result = await EstablishTunnelAsync(link, setup.Token, path, endpoint: relay,
                    requestKeepAlive: _opt.IsRelayMode && _opt.Reconnect && owner.NegotiatedTransport == "h3");
                if (!result.Ok) throw new IOException(result.Error);
                using var crypto = result.Crypto!;
                var active = result.Network ?? throw new IOException("Missing accepted VeilNet plan");
                using var device = await slot.AcquireAsync(
                    active.Contract,
                    hold,
                    _opt.DeviceFactory is not null ? ct2 => _opt.DeviceFactory(active, ct2) : active.OpenAsync,
                    setup.Token);
                started = Stopwatch.GetTimestamp();
                _log.Info($"VeilNet {_opt.VeilNet!.Interface} active via {PacketPump.Mode(path)} MTU={active.Mtu}");
                using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var run = PacketPump.RunAsync(device, active, link, path, crypto, session.Token, _log.Info,
                    result.NetworkKeepAlive ? PacketPump.RelayProbeInterval : default);
                var recover = _routes.Background && path.Data == null && _opt.Reconnect &&
                    _opt.Mode != RouteMode.PreferRelay;
                var tasks = new List<Task> { run };
                var monitor = recover ? WatchUpgradeAsync(recovery, relay, session.Token) : null;
                if (monitor != null) tasks.Add(monitor);
                var quality = _opt.Reconnect ? _pool?.MonitorAsync(relay, MeasureAsync, _log.Info, session.Token) : null;
                if (quality != null) tasks.Add(quality);
                try
                {
                    var first = await Task.WhenAny(tasks);
                    if (first == quality && !ct.IsCancellationRequested)
                        throw new IOException("Repeated relay health failures with a reachable alternative");
                    if (first == monitor && await monitor!)
                    {
                        upgrade = true;
                        _log.Info("VeilNet direct path confirmed twice, reopening session");
                    }
                }
                finally
                {
                    // A relay disconnect must interrupt any outstanding probe immediately.
                    session.Cancel();
                    try { await Task.WhenAll(tasks); }
                    catch (OperationCanceledException) when (session.IsCancellationRequested) { }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) when (_opt.Reconnect && !ct.IsCancellationRequested)
            {
                _log.Warn($"VeilNet disconnected: {Root(ex).Message}");
            }
            if (!_opt.Reconnect || ct.IsCancellationRequested) break;
            if (selected && !upgrade) _pool?.Penalize(relay);
            var uptime = started == 0 ? TimeSpan.Zero : Stopwatch.GetElapsedTime(started);
            var delay = recovery.NextDelay(uptime, upgrade, Random.Shared.NextDouble());
            _log.Info($"VeilNet reconnect in {delay.TotalSeconds:0.##}s");
            await Task.Delay(delay, ct);
        }
    }

    private async Task<bool> WatchUpgradeAsync(NetworkRecovery recovery, Uri relay, CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(Math.Clamp(_opt.ProbeIntervalSeconds, 10, 3600));
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(delay, ct);
            var candidate = _routes.Current;
            var success = await CheckUpgradeAsync(relay, ct);
            if (recovery.Observe(candidate, success)) return true;
        }
        return false;
    }

    private async Task<double?> MeasureAsync(Uri relay, CancellationToken ct)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(_opt.ConnectTimeout.TotalSeconds, 1, 5)));
        var start = Stopwatch.GetTimestamp();
        try
        {
            await using var owner = new OutboundLink(false, _opt.StreamContentType, _opt.CustomHeaders);
            var link = await owner.ConnectAsync(relay, budget.Token);
            var result = await EstablishTunnelAsync(link, budget.Token, endpoint: relay, health: true);
            result.Crypto?.Dispose();
            return result.Ok ? Stopwatch.GetElapsedTime(start).TotalMilliseconds : null;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return null; }
    }

    private async Task<bool> CheckUpgradeAsync(Uri relay, CancellationToken ct)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(15));
            await using var owner = NewOutboundLink();
            await using var path = new QuicPath();
            var link = await owner.ConnectAsync(relay, budget.Token);
            var result = await EstablishTunnelAsync(link, budget.Token, path, probe: true, endpoint: relay);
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

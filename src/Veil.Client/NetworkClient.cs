using Veil.Client.Core;

namespace Veil.Client;

internal sealed partial class TunnelClient
{
    private readonly VeilNetPlan? _network;

    private async Task RunNetworkAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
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
                using var device = await _network!.OpenAsync(setup.Token);
                _log.Info($"VeilNet {_opt.VeilNet!.Interface} active via {PacketPump.Mode(path)} MTU={_network.Mtu}");
                using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var run = PacketPump.RunAsync(device, _network, link, path, crypto, session.Token);
                var recover = _routes.Background && path.Data == null && _opt.Reconnect &&
                    _opt.Mode != RouteMode.PreferRelay;
                try
                {
                    if (recover)
                    {
                        var delay = TimeSpan.FromSeconds(Math.Clamp(_opt.ProbeIntervalSeconds, 10, 3600));
                        while (await Task.WhenAny(run, Task.Delay(delay, session.Token)) != run &&
                               !session.IsCancellationRequested)
                        {
                            if (await CheckUpgradeAsync(session.Token))
                            {
                                _log.Info("VeilNet direct probe succeeded, reopening the network session");
                                break;
                            }
                        }
                    }
                    else await run;
                }
                finally
                {
                    session.Cancel();
                    await run;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) when (_opt.Reconnect && !ct.IsCancellationRequested)
            {
                _log.Warn($"VeilNet disconnected: {Root(ex).Message}");
            }
            if (!_opt.Reconnect || ct.IsCancellationRequested) break;
            await DelayReconnect(ct);
        }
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

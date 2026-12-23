using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Veil.Client.Core;

namespace Veil.Client;

internal sealed partial class TunnelClient
{
    private UdpClient? _udpListener;

    private IPEndPoint ListenUdp()
    {
        if (_udpListener != null) return (IPEndPoint)_udpListener.Client.LocalEndPoint!;
        var (host, port) = ParseLocal(_opt.Local);
        if (!_opt.IsRelayMode || string.IsNullOrWhiteSpace(_opt.E2eToken) ||
            !TargetMatcher.TryUdp(_opt.Remote, out _) || !TargetMatcher.IsLoopback(host))
            throw new ArgumentException("UDP requires a relay site, E2E token, loopback bind and exact udp://IP:port");
        var ip = host == "localhost" ? IPAddress.Loopback : IPAddress.Parse(host);
        _udpListener = new UdpClient(new IPEndPoint(ip, port));
        var local = (IPEndPoint)_udpListener.Client.LocalEndPoint!;
        _log.Info($"UDP listening on {local} → [{_opt.Site}] {_opt.Remote}");
        return local;
    }

    private async Task RunUdpAsync(CancellationToken ct)
    {
        using var udp = _udpListener!;
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var flows = new Dictionary<IPEndPoint, (Channel<byte[]> Queue, Task Worker)>();
        var monitor = _routes.Background ? MonitorAsync(shutdown.Token) : Task.CompletedTask;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var packet = await udp.ReceiveAsync(ct);
                if (packet.Buffer.Length > DatagramPump.Maximum) continue;
                var peer = packet.RemoteEndPoint;
                if (!flows.TryGetValue(peer, out var flow) || flow.Worker.IsCompleted)
                {
                    foreach (var key in flows.Where(f => f.Value.Worker.IsCompleted).Select(f => f.Key).ToArray())
                        flows.Remove(key);
                    if (flows.Count >= 32) continue;
                    var queue = Channel.CreateBounded<byte[]>(8);
                    flow = (queue, RunFlowAsync(udp, peer, queue.Reader, shutdown.Token));
                    flows[peer] = flow;
                }
                flow.Queue.Writer.TryWrite(packet.Buffer); // overload drops only this datagram
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        finally
        {
            shutdown.Cancel();
            await Task.WhenAll(flows.Values.Select(f => f.Worker));
            await Ignore(monitor);
        }
    }

    private async Task RunFlowAsync(UdpClient local, IPEndPoint peer, ChannelReader<byte[]> queue, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        try
        {
            await using var owner = new OutboundLink(_opt.Insecure);
            await using var path = new QuicPath();
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(Math.Max(20, 2 * _opt.ConnectTimeout.TotalSeconds)));
            var link = await owner.ConnectAsync(_opt.Server, budget.Token);
            var established = await EstablishTunnelAsync(link, budget.Token, path);
            if (!established.Ok) { _log.Warn(established.Error!); return; }
            using var crypto = established.Crypto!;
            await DatagramPump.RunAsync(link, path, crypto, queue.ReadAsync,
                (payload, stop) => local.SendAsync(payload, peer, stop), ct);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _log.Debug($"UDP session ended: {ex.Message}"); }
        finally { Interlocked.Decrement(ref _activeConnections); }
    }
}

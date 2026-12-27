using System.Net;
using System.Net.Sockets;
using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class PacketPumpTests
{
    private sealed class Device : IPacketDevice
    {
        private int _reads, _writes;
        public TaskCompletionSource Delivered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Read(byte[] packet, CancellationToken ct)
        {
            if (++_reads > 2)
            {
                ct.WaitHandle.WaitOne();
                ct.ThrowIfCancellationRequested();
            }
            Convert.FromHexString("450000140000000040010000c0a80102c0a80203").CopyTo(packet, 0);
            if (_reads == 1) packet[0] = 0;
            return 20;
        }

        public bool Write(byte[] packet, int length)
        {
            if (++_writes == 1) return false;
            Delivered.TrySetResult();
            return true;
        }

        public void Dispose() { }
    }

    [Fact]
    public async Task RelayCountsPacketsAndDropsAndStopsTheDeviceReader()
    {
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timer.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var tcp = new TcpClient();
        await tcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        await using var client = new StreamLink(tcp.GetStream());
        await using var server = new StreamLink(peer.GetStream());
        var accept = VeilCrypto.ServerHandshakeAsync(
            (b, t) => FrameIo.ReceiveBinaryMessageAsync(server, b, t),
            (b, t) => server.SendAsync(b, true, t).AsTask(), "test", null, ct);
        using var tx = await VeilCrypto.ClientHandshakeAsync(
            (b, t) => FrameIo.ReceiveBinaryMessageAsync(client, b, t),
            (b, t) => client.SendAsync(b, true, t).AsTask(), "test", null, ct);
        using var rx = await accept;
        using var device = new Device();
        await using var path = new QuicPath();
        var plan = new VeilNetPlan(VeilNetTests.Config());
        string summary = "";
        var run = PacketPump.RunAsync(device, plan, client, path, tx, ct, s => summary = s);
        var frame = new byte[256];
        var n = await FrameIo.ReceiveBinaryMessageAsync(server, frame, ct);
        var plain = new byte[100];
        Assert.Equal(20, rx.Open(frame.AsSpan(0, n), plain));
        Assert.True(plan.Allows(plain.AsSpan(0, 20), false));
        await server.SendAsync(rx.Seal(plain.AsSpan(0, 20)), true, ct); // wrong direction
        plain[14] = 2;
        plain[18] = 1;
        for (int i = 0; i < 2; i++)
            await server.SendAsync(rx.Seal(plain.AsSpan(0, 20)), true, ct);
        await device.Delivered.Task.WaitAsync(ct);
        timer.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Contains("txPackets=1 txBytes=20 rxPackets=1 rxBytes=20", summary);
        Assert.Contains("readBuffers=2", summary);
        Assert.Contains("dropOutbound=1 dropInbound=1 queueFull=0 deviceBusy=1", summary);
    }
}

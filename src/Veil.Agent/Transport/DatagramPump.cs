#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// One authenticated message per datagram. Data and the authorization lease
// have the same lifetime, including when QUIC carries the application stream.
internal static class DatagramPump
{
    internal const int Maximum = 65507;

    internal static async Task RunAsync(IFrameLink control, QuicPath path, VeilCrypto crypto,
        Func<CancellationToken, ValueTask<byte[]>> read,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<int>> write, CancellationToken ct,
        TimeSpan configuredIdle = default)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var idle = configuredIdle > TimeSpan.Zero && configuredIdle < TimeSpan.FromMinutes(1)
            ? configuredIdle : TimeSpan.FromMinutes(1);
        lifetime.CancelAfter(idle);
        var stop = lifetime.Token;
        var data = path.Data ?? control;
        async Task SendAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                var payload = await read(stop);
                if (payload.Length > Maximum) continue;
                await data.SendAsync(crypto.Seal(payload), true, stop);
                lifetime.CancelAfter(idle);
            }
        }
        async Task ReceiveAsync()
        {
            var encrypted = new byte[Maximum + VeilCrypto.NonceLen + VeilCrypto.TagLen];
            var plain = new byte[Maximum];
            while (!stop.IsCancellationRequested)
            {
                var frame = await FrameIo.ReceiveFullMessageAsync(data, encrypted, stop);
                if (frame.Closed) return;
                var size = crypto.Open(encrypted.AsSpan(0, frame.Count), plain);
                await write(plain.AsMemory(0, size), stop);
                lifetime.CancelAfter(idle);
            }
        }
        var tasks = new List<Task> { SendAsync(), ReceiveAsync() };
        if (path.Data != null) tasks.Add(QuicPath.WatchAsync(control, lifetime));
        await Task.WhenAny(tasks);
        lifetime.Cancel();
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }
}

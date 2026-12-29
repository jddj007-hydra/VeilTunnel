using System.Buffers;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// Four-byte big-endian length, high bit means more fragments. Never allocate
// from a received length. Keep one reader and one writer per logical stream.
internal sealed class StreamLink(
    Stream readStream,
    Stream writeStream,
    bool flushOnSend = false,
    Func<ValueTask>? release = null) : IFrameLink
{
    public StreamLink(Stream stream, Func<ValueTask>? release = null)
        : this(stream, stream, flushOnSend: false, release: release)
    {
    }

    private const uint More = 0x80000000;
    private const int Limit = 1024 * 1024;
    private readonly byte[] _header = new byte[4];
    private int _remaining, _readTotal, _writeTotal, _disposed;
    private bool _more;
    public bool IsOpen { get; private set; } = true;
    public string? CloseStatusDescription => null;
    public LinkClose? CloseStatus { get; private set; }

    public async ValueTask<FramePart> ReceiveAsync(Memory<byte> buffer, CancellationToken ct)
    {
        if (buffer.IsEmpty) throw new ArgumentException("Empty read buffer");
        if (_remaining == 0)
        {
            int n = await readStream.ReadAsync(_header, ct);
            if (n == 0 && !_more) { IsOpen = false; return FramePart.Eof; }
            if (n == 0) throw new EndOfStreamException();
            await readStream.ReadExactlyAsync(_header.AsMemory(n), ct);
            uint header = BinaryPrimitives.ReadUInt32BigEndian(_header);
            _more = (header & More) != 0;
            _remaining = (int)(header & ~More);
            if (_remaining > Limit - _readTotal || (_more && _remaining == 0))
                throw new IOException("Invalid relay fragment");
            _readTotal += _remaining;
        }
        int size = Math.Min(buffer.Length, _remaining);
        await readStream.ReadExactlyAsync(buffer[..size], ct);
        _remaining -= size;
        bool end = _remaining == 0 && !_more;
        if (end) _readTotal = 0;
        return new(size, end);
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> bytes, bool endOfMessage, CancellationToken ct)
    {
        if (bytes.Length > Limit - _writeTotal || (!endOfMessage && bytes.IsEmpty))
            throw new IOException("Invalid relay message length");
        _writeTotal = endOfMessage ? 0 : _writeTotal + bytes.Length;
        var buf = ArrayPool<byte>.Shared.Rent(4 + bytes.Length);
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)bytes.Length | (endOfMessage ? 0 : More));
            bytes.CopyTo(buf.AsMemory(4));
            await writeStream.WriteAsync(buf.AsMemory(0, bytes.Length + 4), ct);
            if (flushOnSend)
                await writeStream.FlushAsync(ct);
        }
        finally { ArrayPool<byte>.Shared.Return(buf); }
    }

    public Task CloseAsync(LinkClose status, string reason, CancellationToken ct)
    {
        IsOpen = false;
        CloseStatus = status;
        return Task.CompletedTask; // owning scope sends EOF when it disposes the stream
    }

    public void Abort()
    {
        IsOpen = false;
        try { writeStream.Dispose(); } catch { }
        if (!ReferenceEquals(readStream, writeStream))
        {
            try { readStream.Dispose(); } catch { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        IsOpen = false;
        try
        {
            if (release != null)
            {
                await release();
            }
            else
            {
                await writeStream.DisposeAsync();
                if (!ReferenceEquals(readStream, writeStream))
                    await readStream.DisposeAsync();
            }
        }
        catch
        {
            try { writeStream.Dispose(); } catch { }
            if (!ReferenceEquals(readStream, writeStream))
            {
                try { readStream.Dispose(); } catch { }
            }
            throw;
        }
    }

    internal static async Task<IFrameLink> DialAsync(Uri uri, bool insecure, CancellationToken ct)
    {
        if (!RelayPolicy.IsNative(uri)) throw new ArgumentException("Invalid native relay URL");
        if (insecure && !uri.IsLoopback) throw new ArgumentException("Native TLS requires certificate verification");
        var tls = new SslClientAuthenticationOptions { TargetHost = uri.IdnHost };
        if (insecure) tls.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        if (uri.Scheme == "quic") return await QuicRelay.DialAsync(uri, tls, insecure, ct);

        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(uri.IdnHost, uri.Port, ct);
            var net = tcp.GetStream();
            if (uri.Scheme == "tcp") return new StreamLink(net);
            var secure = new SslStream(net);
            try
            {
                await secure.AuthenticateAsClientAsync(tls, ct);
                return new StreamLink(secure);
            }
            catch { await secure.DisposeAsync(); throw; }
        }
        catch { tcp.Dispose(); throw; }
    }
}

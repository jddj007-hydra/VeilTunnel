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
    Func<ValueTask>? release = null,
    bool disposeStreams = true) : IFrameLink
{
    public StreamLink(Stream stream, Func<ValueTask>? release = null)
        : this(stream, stream, flushOnSend: false, release: release, disposeStreams: true)
    {
    }

    private const uint More = 0x80000000;
    private const int Limit = 1024 * 1024;
    private readonly byte[] _header = new byte[4];
    private byte[]? _readAhead;
    private ReadOnlyMemory<byte> _pending;
    private int _remaining, _readTotal, _writeTotal, _disposed;
    private bool _more;
    public bool IsOpen { get; private set; } = true;
    public string? CloseStatusDescription => null;
    public LinkClose? CloseStatus { get; private set; }

    // Only read ahead in the packet data phase. One ordinary read returns
    // whatever is ready, even if that is only part of a header.
    internal void EnableReadAhead() => _readAhead ??= new byte[16 * 1024];

    private int Take(Span<byte> destination)
    {
        int n = Math.Min(destination.Length, _pending.Length);
        _pending.Span[..n].CopyTo(destination);
        _pending = _pending[n..];
        return n;
    }

    internal sealed class MessageBatch(StreamLink link)
    {
        private readonly byte[] _storage = new byte[16 * 1024];
        private int _size;
        internal int Available => _storage.Length - _size - 4;
        internal Span<byte> Payload => _storage.AsSpan(_size + 4);

        internal void Commit(int length)
        {
            if (length <= 0 || length > Available || link._writeTotal != 0)
                throw new IOException("Invalid packet batch");
            BinaryPrimitives.WriteUInt32BigEndian(_storage.AsSpan(_size), (uint)length);
            _size += length + 4;
        }

        internal ValueTask SendAsync(CancellationToken ct)
        {
            var bytes = _storage.AsMemory(0, _size);
            _size = 0;
            return link.WriteAsync(bytes, ct);
        }
    }

    public async ValueTask<FramePart> ReceiveAsync(Memory<byte> buffer, CancellationToken ct)
    {
        if (buffer.IsEmpty) throw new ArgumentException("Empty read buffer");
        ct.ThrowIfCancellationRequested(); // buffered frames may need no stream reads
        if (_remaining == 0)
        {
            int n;
            if (_readAhead == null)
                n = await readStream.ReadAsync(_header, ct);
            else
            {
                if (_pending.IsEmpty)
                    _pending = _readAhead.AsMemory(0, await readStream.ReadAsync(_readAhead, ct));
                n = Take(_header);
            }
            if (n == 0 && !_more) { IsOpen = false; return FramePart.Eof; }
            if (n == 0) throw new EndOfStreamException();
            if (n < 4) await readStream.ReadExactlyAsync(_header.AsMemory(n), ct);
            uint header = BinaryPrimitives.ReadUInt32BigEndian(_header);
            _more = (header & More) != 0;
            _remaining = (int)(header & ~More);
            if (_remaining > Limit - _readTotal || (_more && _remaining == 0))
                throw new IOException("Invalid relay fragment");
            _readTotal += _remaining;
        }
        int size = Math.Min(buffer.Length, _remaining);
        int buffered = _pending.IsEmpty ? 0 : Take(buffer.Span[..size]);
        if (buffered < size) await readStream.ReadExactlyAsync(buffer[buffered..size], ct);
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
            await WriteAsync(buf.AsMemory(0, bytes.Length + 4), ct);
        }
        finally { ArrayPool<byte>.Shared.Return(buf); }
    }

    private async ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken ct)
    {
        await writeStream.WriteAsync(bytes, ct);
        if (flushOnSend) await writeStream.FlushAsync(ct);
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
            if (disposeStreams)
            {
                await writeStream.DisposeAsync();
                if (!ReferenceEquals(readStream, writeStream))
                    await readStream.DisposeAsync();
            }
        }
        finally
        {
            if (release != null)
                await release();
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

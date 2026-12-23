using System.Net.WebSockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Binary framing helpers and thread-safe sealed-frame channel wrapper.
/// Holds a send lock across Seal() + SendAsync() so AES-GCM counters never reorder on control channels.
/// </summary>
internal sealed class SealedChannel : IDisposable
{
    private readonly IFrameLink _ws;
    private readonly VeilCrypto _crypto;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly byte[] _sealedRecvBuf;
    private bool _disposed;

    public SealedChannel(IFrameLink ws, VeilCrypto crypto, int maxPlaintextBytes = 64 * 1024)
    {
        _ws = ws;
        _crypto = crypto;
        _sealedRecvBuf = new byte[maxPlaintextBytes + VeilCrypto.NonceLen + VeilCrypto.TagLen + 64];
    }

    public ReadOnlySpan<byte> TranscriptHash => _crypto.TranscriptHash;

    public async Task SendSealedAsync(ReadOnlyMemory<byte> plaintext, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var frame = _crypto.Seal(plaintext.Span);
            await _ws.SendAsync(frame, endOfMessage: true, ct).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    /// <returns>Plaintext length, 0 for empty/non-binary frame, or -1 when peer closed WebSocket.</returns>
    public async Task<int> ReceiveSealedAsync(byte[] plainDst, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var result = await FrameIo.ReceiveFullMessageAsync(_ws, _sealedRecvBuf, ct).ConfigureAwait(false);
        if (result.Closed)
            return -1;
        if (result.Count == 0)
            return 0;

        return _crypto.Open(_sealedRecvBuf.AsSpan(0, result.Count), plainDst);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _sendLock.Dispose();
        _crypto.Dispose();
    }
}

internal static class FrameIo
{
    public static async Task<int> ReceiveBinaryMessageAsync(IFrameLink link, byte[] buffer, CancellationToken ct)
    {
        var part = await ReceiveFullMessageAsync(link, buffer, ct);
        if (part.Closed) throw new EndOfStreamException("Closed during handshake");
        return part.Count;
    }

    public static async ValueTask<FramePart> ReceiveFullMessageAsync(IFrameLink link, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (true)
        {
            if (offset >= buffer.Length) throw new IOException("Message exceeds buffer");
            var part = await link.ReceiveAsync(buffer.AsMemory(offset), ct);
            if (part.Closed) return FramePart.Eof;
            offset += part.Count;
            if (part.EndOfMessage) return new(offset, true);
        }
    }

    public static async Task SafeCloseAsync(IFrameLink? link, LinkClose status, string reason, CancellationToken ct)
    {
        if (link == null) return;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            await link.CloseAsync(status, reason, deadline.Token);
        }
        catch { try { link.Abort(); } catch { } }
    }
}

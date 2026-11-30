using System.Net.WebSockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// WebSocket framing helpers and thread-safe sealed-frame channel wrapper.
/// Holds a send lock across Seal() + SendAsync() so AES-GCM counters never reorder on control channels.
/// </summary>
internal sealed class SealedWsChannel : IDisposable
{
    private readonly WebSocket _ws;
    private readonly VeilCrypto _crypto;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly byte[] _sealedRecvBuf;
    private bool _disposed;

    public SealedWsChannel(WebSocket ws, VeilCrypto crypto, int maxPlaintextBytes = 64 * 1024)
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
            await _ws.SendAsync(frame, WebSocketMessageType.Binary, endOfMessage: true, ct).ConfigureAwait(false);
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
        var result = await WsFrameIo.ReceiveFullMessageAsync(_ws, _sealedRecvBuf, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            return -1;
        if (result.MessageType != WebSocketMessageType.Binary || result.Count == 0)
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

internal static class WsFrameIo
{
    public static async Task<int> ReceiveBinaryMessageAsync(WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var result = await ReceiveFullMessageAsync(ws, buffer, ct).ConfigureAwait(false);
        if (result.MessageType == WebSocketMessageType.Close)
            throw new WebSocketException("closed during handshake");
        if (result.MessageType != WebSocketMessageType.Binary)
            throw new InvalidOperationException("non-binary handshake frame");
        return result.Count;
    }

    public static async Task<WebSocketReceiveResult> ReceiveFullMessageAsync(
        WebSocket ws, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (true)
        {
            if (offset >= buffer.Length)
                throw new InvalidOperationException("WebSocket message exceeds buffer.");

            var result = await ws.ReceiveAsync(
                new ArraySegment<byte>(buffer, offset, buffer.Length - offset),
                ct).ConfigureAwait(false);
            offset += result.Count;

            if (result.MessageType == WebSocketMessageType.Close)
            {
                return new WebSocketReceiveResult(
                    offset,
                    WebSocketMessageType.Close,
                    endOfMessage: true,
                    result.CloseStatus,
                    result.CloseStatusDescription);
            }

            if (result.EndOfMessage)
                return new WebSocketReceiveResult(offset, result.MessageType, endOfMessage: true);
        }
    }

    public static async Task SafeCloseAsync(
        WebSocket? ws,
        WebSocketCloseStatus status,
        string description,
        CancellationToken ct)
    {
        if (ws is null || ws.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
            return;
        try
        {
            using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            closeCts.CancelAfter(TimeSpan.FromSeconds(3));
            await ws.CloseAsync(status, description, closeCts.Token).ConfigureAwait(false);
        }
        catch
        {
            try { ws.Abort(); } catch { /* ignore */ }
        }
    }
}

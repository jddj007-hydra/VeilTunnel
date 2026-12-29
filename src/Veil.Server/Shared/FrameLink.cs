using System.Net.WebSockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal enum LinkClose { NormalClosure = 1000, ProtocolError = 1002, InvalidPayloadData = 1007, PolicyViolation = 1008, InternalServerError = 1011 }
internal readonly record struct FramePart(int Count, bool EndOfMessage)
{
    public bool Closed => Count < 0;
    public static FramePart Eof => new(-1, true);
}

// One reader and one writer. A fragment may be smaller than the logical message.
internal interface IFrameLink : IAsyncDisposable
{
    bool IsOpen { get; }
    string? CloseStatusDescription { get; }
    LinkClose? CloseStatus { get; }
    ValueTask SendAsync(ReadOnlyMemory<byte> bytes, bool endOfMessage, CancellationToken ct);
    ValueTask<FramePart> ReceiveAsync(Memory<byte> buffer, CancellationToken ct);
    Task CloseAsync(LinkClose status, string reason, CancellationToken ct);
    void Abort();
}

internal sealed class WebSocketLink(WebSocket socket) : IFrameLink
{
    public bool IsOpen => socket.State == WebSocketState.Open;
    public string? CloseStatusDescription => socket.CloseStatusDescription;
    public LinkClose? CloseStatus => (LinkClose?)socket.CloseStatus;
    public ValueTask SendAsync(ReadOnlyMemory<byte> bytes, bool endOfMessage, CancellationToken ct) =>
        socket.SendAsync(bytes, WebSocketMessageType.Binary, endOfMessage, ct);
    public async ValueTask<FramePart> ReceiveAsync(Memory<byte> buffer, CancellationToken ct)
    {
        var part = await socket.ReceiveAsync(buffer, ct);
        return part.MessageType switch
        {
            WebSocketMessageType.Binary => new(part.Count, part.EndOfMessage),
            WebSocketMessageType.Close => FramePart.Eof,
            _ => throw new IOException("Expected binary frame")
        };
    }
    public Task CloseAsync(LinkClose status, string reason, CancellationToken ct) =>
        socket.State is WebSocketState.Open or WebSocketState.CloseReceived
            ? socket.CloseAsync((WebSocketCloseStatus)status, reason, ct) : Task.CompletedTask;
    public void Abort() => socket.Abort();
    public ValueTask DisposeAsync() { socket.Dispose(); return ValueTask.CompletedTask; }
}

internal sealed class OutboundLink(
    bool insecure,
    string? streamContentType = null,
    IReadOnlyDictionary<string, string>? customHeaders = null) : IAsyncDisposable
{
    private readonly string _contentType = string.IsNullOrWhiteSpace(streamContentType)
        ? TrafficProfile.DefaultContentType
        : streamContentType.Trim();
    private readonly IReadOnlyDictionary<string, string>? _headers =
        TrafficProfile.FilterCustomHeaders(customHeaders);

    public IFrameLink? Link { get; private set; }
    public string? NegotiatedTransport { get; private set; }

    public async Task<IFrameLink> ConnectAsync(Uri uri, CancellationToken ct)
    {
        if (Link != null) throw new InvalidOperationException("Already connected");

        if (uri.Scheme is "ws" or "wss")
        {
            NegotiatedTransport = uri.Scheme;
            return Link = await DialWebSocketAsync(uri, insecure, _headers, ct).ConfigureAwait(false);
        }

        if (RelayPolicy.IsHttpStream(uri))
        {
            var (httpLink, transport) = await HttpStreamLink
                .DialAsync(uri, insecure, _contentType, _headers, ct)
                .ConfigureAwait(false);
            NegotiatedTransport = transport;
            return Link = httpLink;
        }

        NegotiatedTransport = uri.Scheme;
        return Link = await StreamLink.DialAsync(uri, insecure, ct).ConfigureAwait(false);
    }

    internal static async Task<IFrameLink> DialWebSocketAsync(
        Uri uri,
        bool insecure,
        IReadOnlyDictionary<string, string>? customHeaders,
        CancellationToken ct)
    {
        var socket = new ClientWebSocket();
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
        if (insecure) socket.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        if (customHeaders is not null)
        {
            foreach (var (k, v) in customHeaders)
                socket.Options.SetRequestHeader(k, v);
        }
        try
        {
            await socket.ConnectAsync(uri, ct).ConfigureAwait(false);
            return new WebSocketLink(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public ValueTask DisposeAsync() => Link?.DisposeAsync() ?? ValueTask.CompletedTask;
}

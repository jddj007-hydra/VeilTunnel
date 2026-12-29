using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Quic;
using System.Net.Security;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Full-duplex HTTP/2 and HTTP/3 streaming transport over standard HTTPS (ALPN h2 / h3).
/// Supports explicit schemes (h2://, h3://) and automatic HTTPS downgrade (h3 → h2 → wss).
/// </summary>
#pragma warning disable CA2252, CA1416
internal static class HttpStreamLink
{
    public const string DefaultContentType = "application/octet-stream";

    private static readonly ConcurrentDictionary<bool, HttpMessageInvoker> Invokers = new();

    private static HttpMessageInvoker GetInvoker(bool insecure, bool dedicated)
    {
        return dedicated ? Create(insecure) : Invokers.GetOrAdd(insecure, Create);

        static HttpMessageInvoker Create(bool allowInsecure)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseCookies = false,
                EnableMultipleHttp2Connections = false,
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
                KeepAlivePingDelay = TimeSpan.FromSeconds(30),
                KeepAlivePingTimeout = TimeSpan.FromSeconds(15),
                KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always
            };
            if (allowInsecure)
            {
                handler.SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = static (_, _, _, _) => true
                };
            }
            return new HttpMessageInvoker(handler, disposeHandler: true);
        }
    }

    internal static async Task<(IFrameLink Link, string Transport)> DialAsync(
        Uri uri,
        bool insecure,
        string contentType,
        IReadOnlyDictionary<string, string>? customHeaders,
        CancellationToken ct)
    {
        if (!RelayPolicy.IsHttpStream(uri))
            throw new ArgumentException($"Invalid HTTP stream URL: {uri}");

        if (uri.Scheme == "h2")
            return (await DialSingleAsync(ToHttpsUri(uri), HttpVersion.Version20, insecure, contentType, customHeaders, ct).ConfigureAwait(false), "h2");

        if (uri.Scheme == "h3")
        {
            ct.ThrowIfCancellationRequested();
            var target = ToHttpsUri(uri);
            try
            {
                return (await DialSingleAsync(target, HttpVersion.Version30, insecure, contentType, customHeaders, ct).ConfigureAwait(false), "h3");
            }
            catch (HttpRequestException ex) when (!ct.IsCancellationRequested &&
                ex.HttpRequestError == HttpRequestError.VersionNegotiationError &&
                ex.InnerException is HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError })
            {
                // SocketsHttpHandler can reject the authority for ten minutes after a failed dial.
                // Retry only this pre-request failure. Keep active streams on the shared pool.
                return (await DialSingleAsync(target, HttpVersion.Version30, insecure, contentType, customHeaders, ct,
                    dedicated: true).ConfigureAwait(false), "h3");
            }
        }

        // Auto mode for https:// — try h3 (fast budget) → h2 → wss on the same origin and path.
        var httpsUri = ToHttpsUri(uri);
        Exception? lastError = null;

        if (QuicConnection.IsSupported)
        {
            try
            {
                using var h3Budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
                h3Budget.CancelAfter(TimeSpan.FromMilliseconds(2500));
                var h3Link = await DialSingleAsync(httpsUri, HttpVersion.Version30, insecure, contentType, customHeaders, h3Budget.Token)
                    .ConfigureAwait(false);
                return (h3Link, "h3");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex;
            }
        }

        try
        {
            using var h2Budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            h2Budget.CancelAfter(TimeSpan.FromSeconds(4));
            var h2Link = await DialSingleAsync(httpsUri, HttpVersion.Version20, insecure, contentType, customHeaders, h2Budget.Token)
                .ConfigureAwait(false);
            return (h2Link, "h2");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            lastError = ex;
        }

        var wssUri = new UriBuilder(httpsUri) { Scheme = "wss" }.Uri;
        try
        {
            var wsLink = await OutboundLink.DialWebSocketAsync(wssUri, insecure, customHeaders, ct).ConfigureAwait(false);
            return (wsLink, "wss");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new IOException(
                $"HTTPS auto transport failed (h3/h2/wss): {ex.Message}",
                lastError ?? ex);
        }
    }

    internal static Uri ToHttpsUri(Uri uri) =>
        new UriBuilder(uri) { Scheme = "https" }.Uri;

    private static async Task<IFrameLink> DialSingleAsync(
        Uri httpsUri,
        Version version,
        bool insecure,
        string contentType,
        IReadOnlyDictionary<string, string>? customHeaders,
        CancellationToken ct,
        bool dedicated = false)
    {
        if (version == HttpVersion.Version30 && !QuicConnection.IsSupported)
            throw new PlatformNotSupportedException("HTTP/3 (QUIC) is unavailable on this platform.");

        var duplex = new DuplexStreamContent(contentType);
        var request = new HttpRequestMessage(HttpMethod.Post, httpsUri)
        {
            Version = version,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = duplex
        };
        if (customHeaders is not null)
        {
            foreach (var (k, v) in customHeaders)
                request.Headers.TryAddWithoutValidation(k, v);
        }

        var invoker = GetInvoker(insecure, dedicated);
        HttpResponseMessage? response = null;

        void Release(Stream? responseStream)
        {
            duplex.Complete();
            try { responseStream?.Dispose(); } catch { }
            try { response?.Dispose(); }
            finally
            {
                request.Dispose();
                if (dedicated) invoker.Dispose();
            }
        }

        try
        {
            response = await invoker.SendAsync(request, ct).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new IOException($"HTTP/{version.Major} tunnel rejected with status {(int)response.StatusCode}");
            }

            var expectedMedia = MediaTypeHeaderValue.TryParse(contentType, out var exp) && !string.IsNullOrWhiteSpace(exp.MediaType)
                ? exp.MediaType
                : DefaultContentType;
            var actualMedia = response.Content.Headers.ContentType?.MediaType;
            if (!string.Equals(actualMedia, expectedMedia, StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException($"HTTP/{version.Major} response is not a tunnel stream (Content-Type: '{actualMedia ?? "(none)"}')");
            }

            var reqStream = await duplex.StreamTask.WaitAsync(ct).ConfigureAwait(false);
            var respStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);

            return new StreamLink(
                respStream,
                reqStream,
                flushOnSend: true,
                release: () =>
                {
                    Release(respStream);
                    return ValueTask.CompletedTask;
                },
                disposeStreams: false);
        }
        catch
        {
            Release(null);
            throw;
        }
    }

    private sealed class DuplexStreamContent : HttpContent
    {
        private readonly TaskCompletionSource<Stream> _streamReady =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _done =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public DuplexStreamContent(string contentType)
        {
            Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
        }

        public Task<Stream> StreamTask => _streamReady.Task;

        public void Complete()
        {
            _streamReady.TrySetCanceled();
            _done.TrySetResult();
        }

        protected override bool TryComputeLength(out long length)
        {
            length = -1;
            return false;
        }

        protected override async Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context,
            CancellationToken cancellationToken)
        {
            // Flush headers immediately so HTTP/2 and HTTP/3 transmit POST HEADERS on reused connections.
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            _streamReady.TrySetResult(stream);
            using var reg = cancellationToken.Register(() => _done.TrySetResult());
            await _done.Task.ConfigureAwait(false);
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
            => SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                Complete();
            base.Dispose(disposing);
        }
    }
}
#pragma warning restore CA2252, CA1416

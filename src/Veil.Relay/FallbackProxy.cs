using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http.Features;

namespace Veil.Relay;

/// <summary>
/// Lightweight BCL-only reverse proxy used by standalone Veil.Relay to forward
/// non-tunnel HTTP traffic to a real decoy/upstream website.
/// </summary>
internal sealed class FallbackProxy : IDisposable
{
    private static readonly HashSet<string> HopByHopHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection",
        "Keep-Alive",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "TE",
        "Trailers",
        "Transfer-Encoding",
        "Upgrade",
        "Host"
    };

    private readonly Uri _baseUri;
    private readonly string _basePath;
    private readonly HttpClient _http;
    private readonly ILogger _logger;

    public FallbackProxy(string fallbackUrl, ILogger logger)
    {
        _baseUri = ParseAndValidateBaseUri(fallbackUrl);
        _basePath = _baseUri.AbsolutePath.TrimEnd('/');
        _logger = logger;
        _http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        })
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    public Uri BaseUri => _baseUri;

    public static Uri ParseAndValidateBaseUri(string fallbackUrl)
    {
        if (string.IsNullOrWhiteSpace(fallbackUrl))
            throw new ArgumentException("FallbackUrl must not be empty.", nameof(fallbackUrl));

        if (!Uri.TryCreate(fallbackUrl.Trim(), UriKind.Absolute, out var uri))
            throw new ArgumentException($"Invalid FallbackUrl: '{fallbackUrl}'.", nameof(fallbackUrl));

        if (uri.Scheme is not ("http" or "https"))
            throw new ArgumentException("FallbackUrl must use http or https scheme.", nameof(fallbackUrl));

        if (string.IsNullOrWhiteSpace(uri.Host))
            throw new ArgumentException("FallbackUrl must include a host.", nameof(fallbackUrl));

        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("FallbackUrl must not contain user info.", nameof(fallbackUrl));

        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
            throw new ArgumentException("FallbackUrl must not contain query or fragment.", nameof(fallbackUrl));

        return uri;
    }

    public async Task ForwardAsync(HttpContext context)
    {
        var req = context.Request;
        var targetUri = BuildTargetUri(req.Path, req.QueryString);

        using var upstreamReq = new HttpRequestMessage(new HttpMethod(req.Method), targetUri);

        // Prefer HTTP body detection feature so HTTP/2 and HTTP/3 bodies without Content-Length are preserved.
        var bodyFeature = context.Features.Get<IHttpRequestBodyDetectionFeature>();
        var hasBody = bodyFeature is not null
            ? bodyFeature.CanHaveBody
            : req.ContentLength is > 0 ||
              req.Headers.ContainsKey("Transfer-Encoding") ||
              !(HttpMethods.IsGet(req.Method) ||
                HttpMethods.IsHead(req.Method) ||
                HttpMethods.IsDelete(req.Method) ||
                HttpMethods.IsTrace(req.Method));

        if (hasBody && req.Body is not null)
        {
            upstreamReq.Content = new StreamContent(req.Body);
        }

        var extraHopHeaders = ParseConnectionTokens(req.Headers.Connection);
        foreach (var header in req.Headers)
        {
            if (IsHopByHop(header.Key, extraHopHeaders))
                continue;

            if (!upstreamReq.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
            {
                upstreamReq.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }
        }

        HttpResponseMessage upstreamResp;
        try
        {
            upstreamResp = await _http.SendAsync(
                upstreamReq,
                HttpCompletionOption.ResponseHeadersRead,
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            _logger.LogDebug(ex, "Fallback proxy upstream request failed for {Method} {Path}", req.Method, req.Path);
            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status502BadGateway;
                await context.Response.WriteAsync("Bad Gateway").ConfigureAwait(false);
            }
            return;
        }

        using (upstreamResp)
        {
            context.Response.StatusCode = (int)upstreamResp.StatusCode;

            var respHopHeaders = ParseConnectionTokens(upstreamResp.Headers.Connection);
            CopyResponseHeaders(upstreamResp.Headers, context.Response.Headers, respHopHeaders);
            CopyResponseHeaders(upstreamResp.Content.Headers, context.Response.Headers, respHopHeaders);

            if (!HttpMethods.IsHead(req.Method))
            {
                await upstreamResp.Content.CopyToAsync(context.Response.Body, context.RequestAborted)
                    .ConfigureAwait(false);
            }
        }
    }

    internal Uri BuildTargetUri(PathString requestPath, QueryString queryString)
    {
        var incoming = requestPath.Value ?? string.Empty;
        if (incoming.Length > 0 && !incoming.StartsWith('/'))
            incoming = "/" + incoming;

        // Prevent scheme-relative / host-override tricks such as "//evil.example".
        while (incoming.StartsWith("//", StringComparison.Ordinal))
            incoming = incoming[1..];

        var combinedPath = string.IsNullOrEmpty(_basePath)
            ? (string.IsNullOrEmpty(incoming) ? "/" : incoming)
            : _basePath + incoming;

        var builder = new UriBuilder(_baseUri.Scheme, _baseUri.Host, _baseUri.Port)
        {
            Path = combinedPath,
            Query = queryString.HasValue ? queryString.Value!.TrimStart('?') : string.Empty
        };

        var target = builder.Uri;
        if (!string.Equals(target.Host, _baseUri.Host, StringComparison.OrdinalIgnoreCase) ||
            target.Port != _baseUri.Port ||
            !string.Equals(target.Scheme, _baseUri.Scheme, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Computed fallback URI escaped configured upstream origin.");
        }

        return target;
    }

    private static bool IsHopByHop(string headerName, HashSet<string>? extra)
        => HopByHopHeaders.Contains(headerName) || (extra is not null && extra.Contains(headerName));

    private static HashSet<string>? ParseConnectionTokens(IEnumerable<string?> values)
    {
        HashSet<string>? tokens = null;
        foreach (var raw in values)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;
            foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                tokens ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                tokens.Add(part);
            }
        }
        return tokens;
    }

    private static void CopyResponseHeaders(
        HttpHeaders source,
        IHeaderDictionary destination,
        HashSet<string>? extraHopHeaders)
    {
        foreach (var header in source)
        {
            if (IsHopByHop(header.Key, extraHopHeaders))
                continue;
            destination[header.Key] = header.Value.ToArray();
        }
    }

    public void Dispose() => _http.Dispose();
}

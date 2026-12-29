using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

namespace Veil.Server;

/// <summary>
/// Server-side detection and stream preparation for HTTP/2 and HTTP/3 full-duplex POST tunnels.
/// </summary>
internal static class HttpStreamServer
{
    public const string DefaultContentType = "application/octet-stream";

    public static bool IsTunnelStreamRequest(HttpContext context, string expectedContentType = DefaultContentType)
    {
        var req = context.Request;
        if (!HttpMethods.IsPost(req.Method))
            return false;

        if (!HttpProtocol.IsHttp2(req.Protocol) && !HttpProtocol.IsHttp3(req.Protocol))
            return false;

        if (req.ContentLength is not null)
            return false;

        if (string.IsNullOrWhiteSpace(req.ContentType))
            return false;

        if (!MediaTypeHeaderValue.TryParse(req.ContentType, out var parsed) ||
            string.IsNullOrWhiteSpace(parsed.MediaType))
            return false;

        var expectedMediaType = MediaTypeHeaderValue.TryParse(expectedContentType, out var exp) &&
                                !string.IsNullOrWhiteSpace(exp.MediaType)
            ? exp.MediaType
            : DefaultContentType;

        return string.Equals(parsed.MediaType, expectedMediaType, StringComparison.OrdinalIgnoreCase);
    }

    public static async Task PrepareStreamResponseAsync(
        HttpContext context,
        string contentType = DefaultContentType)
    {
        // Disable Kestrel min-data-rate and request-size limits for long-lived tunnel streams.
        if (context.Features.Get<IHttpMinRequestBodyDataRateFeature>() is { } reqRate)
            reqRate.MinDataRate = null;
        if (context.Features.Get<IHttpMinResponseDataRateFeature>() is { } respRate)
            respRate.MinDataRate = null;
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } maxBody)
            maxBody.MaxRequestBodySize = null;

        context.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = string.IsNullOrWhiteSpace(contentType) ? DefaultContentType : contentType;

        // Flush response headers immediately so the client's ResponseHeadersRead completes.
        await context.Response.BodyWriter.FlushAsync(context.RequestAborted).ConfigureAwait(false);
    }
}

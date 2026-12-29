using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;

namespace Veil.Server;

/// <summary>
/// ASP.NET Core middleware that hosts the tunnel endpoint.
/// Non-matching paths fall through to the rest of the pipeline unchanged.
/// Auth is E2E only (token bound into session KDF) — HTTP upgrade carries no secret.
/// </summary>
public sealed class VeilMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IOptionsMonitor<VeilOptions> _options;
    private readonly ILogger<VeilMiddleware> _logger;
    private readonly VeilSessionGate _gate;
    private readonly bool _enforcePath;
    private readonly bool _hasNext;

    public VeilMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilOptions> options,
        ILogger<VeilMiddleware> logger,
        VeilSessionGate gate)
        : this(next, options, logger, gate, enforcePath: true, hasNext: true)
    {
    }

    internal VeilMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilOptions> options,
        ILogger<VeilMiddleware> logger,
        VeilSessionGate gate,
        bool enforcePath,
        bool hasNext = false)
    {
        _next = next;
        _options = options;
        _logger = logger;
        _gate = gate;
        _enforcePath = enforcePath;
        _hasNext = hasNext;
    }

    public Task InvokeAsync(HttpContext context) => InvokeCoreAsync(context, pathAlreadyMatched: false);

    /// <summary>
    /// Used by <c>MapVeil</c> where routing already selected this handler.
    /// </summary>
    internal Task InvokeMatchedAsync(HttpContext context) => InvokeCoreAsync(context, pathAlreadyMatched: true);

    private async Task InvokeCoreAsync(HttpContext context, bool pathAlreadyMatched)
    {
        var opts = _options.CurrentValue;

        if (_enforcePath && !pathAlreadyMatched && !IsTunnelPath(context.Request.Path, opts.Path))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (!context.WebSockets.IsWebSocketRequest)
        {
            var streamContentType = string.IsNullOrWhiteSpace(opts.StreamContentType)
                ? TrafficProfile.DefaultContentType
                : opts.StreamContentType.Trim();
            if (HttpStreamServer.IsTunnelStreamRequest(context, streamContentType))
            {
                var streamIp = GetClientIp(context);
                var streamSessionId = ShortId();
                if (!_gate.TryEnter(streamSessionId, opts.MaxSessions))
                {
                    _logger.LogWarning("Tunnel session limit reached ({Max})", opts.MaxSessions);
                    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                    return;
                }

                IFrameLink? streamLink = null;
                try
                {
                    await HttpStreamServer.PrepareStreamResponseAsync(context, streamContentType).ConfigureAwait(false);
                    streamLink = new StreamLink(context.Request.Body, context.Response.Body, flushOnSend: true);
                    _logger.LogInformation("[{Id}] HTTP stream accepted from {IP} ({Proto})",
                        streamSessionId, streamIp, context.Request.Protocol);
                    await RunSessionAsync(streamLink, opts, streamIp, streamSessionId, context.RequestAborted)
                        .ConfigureAwait(false);
                }
                catch
                {
                    if (streamLink is null)
                        _gate.Exit(streamSessionId);
                    throw;
                }
                return;
            }

            if (opts.FallbackToNextMiddleware)
            {
                if (_hasNext)
                {
                    await _next(context).ConfigureAwait(false);
                    return;
                }

                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            // Look like a boring API that only accepts a specific upgrade.
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("Bad Request").ConfigureAwait(false);
            return;
        }

        var clientIp = GetClientIp(context);

        var sessionId = ShortId();
        if (!_gate.TryEnter(sessionId, opts.MaxSessions))
        {
            _logger.LogWarning("Tunnel session limit reached ({Max})", opts.MaxSessions);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        IFrameLink? link = null;
        try
        {
            // Accept without inspecting Authorization / custom API-key headers.
            var ws = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
            link = new WebSocketLink(ws);
            _logger.LogInformation(
                "[{Id}] WebSocket accepted from {IP}",
                sessionId,
                clientIp);

            await RunSessionAsync(link, opts, clientIp, sessionId, context.RequestAborted).ConfigureAwait(false);
        }
        catch
        {
            _gate.Exit(sessionId);
            if (link is not null)
                await link.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Serves a pre-established non-WebSocket <see cref="IFrameLink"/> (e.g. HTTP/2, HTTP/3, or StreamLink).
    /// Returns false if the session gate is full (the link is closed and disposed).
    /// </summary>
    internal async Task<bool> ServeAsync(IFrameLink link, string remoteIp, CancellationToken ct)
    {
        var opts = _options.CurrentValue;
        var sessionId = ShortId();
        if (!_gate.TryEnter(sessionId, opts.MaxSessions))
        {
            _logger.LogWarning("Tunnel session limit reached ({Max})", opts.MaxSessions);
            try
            {
                await FrameIo.SafeCloseAsync(link, LinkClose.NormalClosure, "busy", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            finally
            {
                await link.DisposeAsync().ConfigureAwait(false);
            }
            return false;
        }

        _logger.LogInformation("[{Id}] tunnel link accepted from {IP}", sessionId, remoteIp);
        await RunSessionAsync(link, opts, remoteIp, sessionId, ct).ConfigureAwait(false);
        return true;
    }

    private async Task RunSessionAsync(
        IFrameLink link,
        VeilOptions opts,
        string clientIp,
        string sessionId,
        CancellationToken ct)
    {
        try
        {
            var session = new TunnelSession(link, opts, _logger, sessionId);
            await session.RunAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Exit(sessionId);
            await FrameIo.SafeCloseAsync(link, LinkClose.NormalClosure, "bye", CancellationToken.None)
                .ConfigureAwait(false);
            await link.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Best-effort client IP for logging.
    /// Prefers <see cref="ConnectionInfo.RemoteIpAddress"/> (populated by UseForwardedHeaders),
    /// then falls back to X-Real-IP / X-Forwarded-For when the host forgot forwarded-headers middleware
    /// and the direct peer is loopback (typical nginx-on-same-host setup).
    /// </summary>
    internal static string GetClientIp(HttpContext context)
    {
        var remote = context.Connection.RemoteIpAddress;
        if (remote is not null && !IPAddress.IsLoopback(remote))
            return remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4().ToString() : remote.ToString();

        if (context.Request.Headers.TryGetValue("X-Real-IP", out var realIp))
        {
            var v = realIp.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(v) && IPAddress.TryParse(v, out _))
                return v;
        }

        if (context.Request.Headers.TryGetValue("X-Forwarded-For", out var xff))
        {
            var raw = xff.FirstOrDefault();
            if (!string.IsNullOrEmpty(raw))
            {
                var first = raw.Split(',', 2)[0].Trim();
                if (IPAddress.TryParse(first, out _))
                    return first;
            }
        }

        if (remote is null)
            return "unknown";

        return remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4().ToString() : remote.ToString();
    }

    private static bool IsTunnelPath(PathString requestPath, string configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
            return false;

        var a = requestPath.Value?.TrimEnd('/') ?? string.Empty;
        var b = configured.TrimEnd('/');
        if (b.Length == 0)
            b = "/";
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static string ShortId()
    {
        Span<byte> bytes = stackalloc byte[6];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

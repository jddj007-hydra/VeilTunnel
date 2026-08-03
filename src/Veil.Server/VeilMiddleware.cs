using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Veil.Server;

/// <summary>
/// ASP.NET Core middleware that hosts the tunnel WebSocket endpoint.
/// Non-matching paths fall through to the rest of the pipeline unchanged.
/// </summary>
public sealed class VeilMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IOptionsMonitor<VeilOptions> _options;
    private readonly ILogger<VeilMiddleware> _logger;
    private readonly VeilSessionGate _gate;
    private readonly bool _enforcePath;

    public VeilMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilOptions> options,
        ILogger<VeilMiddleware> logger,
        VeilSessionGate gate)
        : this(next, options, logger, gate, enforcePath: true)
    {
    }

    internal VeilMiddleware(
        RequestDelegate next,
        IOptionsMonitor<VeilOptions> options,
        ILogger<VeilMiddleware> logger,
        VeilSessionGate gate,
        bool enforcePath)
    {
        _next = next;
        _options = options;
        _logger = logger;
        _gate = gate;
        _enforcePath = enforcePath;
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
            // Look like a boring API that only accepts a specific upgrade.
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("Bad Request").ConfigureAwait(false);
            return;
        }

        var clientIp = GetClientIp(context);

        // HTTP-layer token is optional. Default auth is E2E (token bound into session KDF).
        if (opts.RequireHttpToken && !IsHttpAuthorized(context, opts))
        {
            _logger.LogWarning("Unauthorized HTTP upgrade from {IP}", clientIp);
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        var sessionId = ShortId();
        if (!_gate.TryEnter(sessionId, opts.MaxSessions))
        {
            _logger.LogWarning("Tunnel session limit reached ({Max})", opts.MaxSessions);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        WebSocket? ws = null;
        try
        {
            ws = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
            _logger.LogInformation(
                "[{Id}] WebSocket accepted from {IP}",
                sessionId,
                clientIp);

            var session = new TunnelSession(ws, opts, _logger, sessionId);
            await session.RunAsync(context.RequestAborted).ConfigureAwait(false);
        }
        finally
        {
            _gate.Exit(sessionId);
            if (ws is not null && ws.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                try
                {
                    await ws.CloseAsync(
                        WebSocketCloseStatus.NormalClosure,
                        "bye",
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch { /* already closing */ }
            }

            ws?.Dispose();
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

        // X-Real-IP (single address) — what our nginx snippet sets.
        if (context.Request.Headers.TryGetValue("X-Real-IP", out var realIp))
        {
            var v = realIp.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(v) && IPAddress.TryParse(v, out _))
                return v;
        }

        // X-Forwarded-For: client, proxy1, proxy2 — take the left-most.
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

        // Normalize trailing slashes so /api/v1/stream and /api/v1/stream/ both match.
        var a = requestPath.Value?.TrimEnd('/') ?? string.Empty;
        var b = configured.TrimEnd('/');
        if (b.Length == 0)
            b = "/";
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Optional HTTP upgrade gate. Off by default — secrets stay out of proxy/WAF logs.
    /// </summary>
    private static bool IsHttpAuthorized(HttpContext context, VeilOptions opts)
    {
        if (string.IsNullOrEmpty(opts.Token))
            return true;

        string? provided = null;

        if (context.Request.Headers.TryGetValue(opts.TokenHeaderName, out var headerVals))
            provided = headerVals.FirstOrDefault();

        if (string.IsNullOrEmpty(provided) &&
            context.Request.Headers.TryGetValue("Authorization", out var authVals))
        {
            var auth = authVals.FirstOrDefault();
            if (!string.IsNullOrEmpty(auth) &&
                auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                provided = auth["Bearer ".Length..].Trim();
            }
        }

        if (string.IsNullOrEmpty(provided) && opts.AllowTokenInQuery)
        {
            if (context.Request.Query.TryGetValue(opts.TokenHeaderName, out var q1))
                provided = q1.FirstOrDefault();
            else if (context.Request.Query.TryGetValue("token", out var q2))
                provided = q2.FirstOrDefault();
            else if (context.Request.Query.TryGetValue("access_token", out var q3))
                provided = q3.FirstOrDefault();
        }

        if (string.IsNullOrEmpty(provided))
            return false;

        return FixedTimeEquals(provided, opts.Token);
    }

    private static bool FixedTimeEquals(string a, string b)
    {
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        if (ba.Length != bb.Length)
        {
            // Still run a compare to reduce timing signal on length.
            CryptographicOperations.FixedTimeEquals(ba, ba);
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static string ShortId()
    {
        Span<byte> bytes = stackalloc byte[6];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

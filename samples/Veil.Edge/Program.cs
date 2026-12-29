using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Veil.Server;
using Veil.Server.Relay;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Transforms;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddVeil(builder.Configuration);

// Optional Mode D Reverse Relay co-hosted on the same 443 Edge entrypoint.
var relaySection = builder.Configuration.GetSection(VeilRelayOptions.SectionName);
var enableRelay = relaySection.GetSection("Sites").GetChildren().Any() ||
                  relaySection.GetSection("Users").GetChildren().Any();
if (enableRelay)
{
    builder.Services.AddVeilRelay(builder.Configuration);
    builder.Services.PostConfigure<VeilRelayOptions>(o =>
    {
        if (string.IsNullOrWhiteSpace(relaySection["FallbackToNextMiddleware"]))
            o.FallbackToNextMiddleware = true;
        if (string.IsNullOrWhiteSpace(relaySection["Path"]))
            o.Path = "/api/v1/relay";
    });
}

var edgeSection = builder.Configuration.GetSection("Edge");
var upstreamUrl = edgeSection["UpstreamUrl"] ?? "http://127.0.0.1:5081/";
var pathRemovePrefix = edgeSection["PathRemovePrefix"] ?? "";
// Host sent to upstream (nginx server_name). Empty = client Host (see StripHostPort).
var upstreamHost = edgeSection["UpstreamHost"]?.Trim() ?? "";
// When UpstreamHost is empty: drop :port from client Host so nginx matches bare server_name.
// Default true — clients often hit Edge as host:18090 while nginx expects host without port.
var stripHostPort = edgeSection.GetValue("StripHostPort", defaultValue: true);

// If a cloud LB / reverse proxy sits in front of Edge, trust it here.
// Local demo: peer is the client (or curl with forged XFF from loopback tools).
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownProxies.Add(IPAddress.Loopback);
    options.KnownProxies.Add(IPAddress.IPv6Loopback);
    // One hop in front of Edge (LB). Direct clients: peer IP is used as-is.
    options.ForwardLimit = 1;
});

builder.Services.AddLogging(l => l.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "HH:mm:ss ";
}));

builder.Services
    .AddReverseProxy()
    .LoadFromMemory(
        routes:
        [
            new RouteConfig
            {
                RouteId = "upstream",
                ClusterId = "upstream",
                Match = new RouteMatch { Path = "{**catch-all}" }
            }
        ],
        clusters:
        [
            new ClusterConfig
            {
                ClusterId = "upstream",
                Destinations = new Dictionary<string, DestinationConfig>(StringComparer.OrdinalIgnoreCase)
                {
                    ["d1"] = new() { Address = upstreamUrl }
                }
            }
        ])
    .AddTransforms(transformBuilder =>
    {
        // Do not let YARP default Host to the upstream authority (127.0.0.1:80).
        // We set Host explicitly below for nginx server_name matching.
        transformBuilder.AddOriginalHost(useOriginal: false);

        if (!string.IsNullOrEmpty(pathRemovePrefix))
            transformBuilder.AddPathRemovePrefix(pathRemovePrefix);

        // SET (not Append) so Backend/nginx can keep ForwardLimit=1.
        transformBuilder.AddXForwarded(ForwardedTransformActions.Set);
        transformBuilder.AddRequestHeaderRemove("X-Real-IP");

        var forcedHost = upstreamHost;
        var stripPort = stripHostPort;

        transformBuilder.AddRequestTransform(transformContext =>
        {
            var http = transformContext.HttpContext;
            var headers = transformContext.ProxyRequest.Headers;

            // --- Host → nginx server_name ---
            var hostForUpstream = ResolveUpstreamHost(http, forcedHost, stripPort);
            headers.Remove("Host");
            if (!string.IsNullOrEmpty(hostForUpstream))
                headers.TryAddWithoutValidation("Host", hostForUpstream);

            // X-Real-IP is not part of AddXForwarded; set for nginx samples.
            var ip = FormatIp(http.Connection.RemoteIpAddress);
            if (!string.IsNullOrEmpty(ip))
            {
                headers.Remove("X-Real-IP");
                headers.TryAddWithoutValidation("X-Real-IP", ip);
            }

            return ValueTask.CompletedTask;
        });
    });

var app = builder.Build();

// Order matters: restore client IP → accept WS → Veil owns its path → proxy the rest.
app.UseForwardedHeaders();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

// Non-matching paths fall through; when FallbackToNextMiddleware is true, non-WS hits
// on the tunnel path also fall through to YARP so probes see the real upstream site.
if (enableRelay)
{
    var veilPath = (builder.Configuration["Veil:Path"] ?? "/api/v1/stream").TrimEnd('/');
    var relayPath = (builder.Configuration["VeilRelay:Path"] ?? "/api/v1/relay").TrimEnd('/');
    if (string.Equals(veilPath, relayPath, StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("Veil:Path and VeilRelay:Path must differ when co-hosting Mode C and Mode D in Veil.Edge.");
}
app.UseVeil();
if (enableRelay)
    app.UseVeilRelay();

app.MapReverseProxy();

app.Logger.LogInformation(
    "Veil.Edge up; upstream={Upstream} host={Host} stripPort={Strip} veilPath={Path} relay={Relay}",
    upstreamUrl,
    string.IsNullOrEmpty(upstreamHost) ? "(client Host)" : upstreamHost,
    stripHostPort,
    builder.Configuration["Veil:Path"] ?? "/api/v1/stream",
    enableRelay);

app.Run();

/// <summary>
/// Pick Host for the upstream hop so nginx can match server_name.
/// Priority: Edge:UpstreamHost → client Host (optionally without port).
/// </summary>
static string? ResolveUpstreamHost(HttpContext http, string forcedHost, bool stripPort)
{
    if (!string.IsNullOrEmpty(forcedHost))
        return forcedHost;

    // Prefer Host header as the client sent it (includes name used for virtual host).
    var raw = http.Request.Headers.Host.ToString();
    if (string.IsNullOrWhiteSpace(raw))
        raw = http.Request.Host.Value ?? "";

    raw = raw.Trim();
    if (raw.Length == 0)
        return null;

    if (!stripPort)
        return raw;

    return StripPort(raw);
}

static string StripPort(string host)
{
    // [IPv6]:port
    if (host.StartsWith('['))
    {
        var close = host.IndexOf(']');
        if (close > 0)
            return host[..(close + 1)];
        return host;
    }

    // hostname:port or IPv4:port — only strip if looks like :digits
    var idx = host.LastIndexOf(':');
    if (idx <= 0)
        return host;

    var portPart = host[(idx + 1)..];
    if (portPart.Length > 0 && portPart.All(char.IsDigit))
        return host[..idx];

    return host;
}

static string? FormatIp(IPAddress? ip)
{
    if (ip is null)
        return null;
    if (ip.IsIPv4MappedToIPv6)
        ip = ip.MapToIPv4();
    return ip.ToString();
}

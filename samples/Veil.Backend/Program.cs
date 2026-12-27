using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

// Trust the immediate proxy on loopback (Edge in local demo, or nginx in prod).
// Edge SETs X-Forwarded-For to the real client IP, so ForwardLimit=1 is correct.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownProxies.Add(IPAddress.Loopback);
    options.KnownProxies.Add(IPAddress.IPv6Loopback);
    options.ForwardLimit = 1;
});

builder.Services.AddLogging(l => l.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "HH:mm:ss ";
}));

var app = builder.Build();

app.UseForwardedHeaders();

app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "veil-backend"
}));

/// <summary>
/// Diagnostics: what client IP the backend actually sees after ForwardedHeaders.
/// Hit via Edge with a forged XFF to verify the SET model.
/// </summary>
app.MapGet("/whoami", (HttpContext ctx) =>
{
    var remote = ctx.Connection.RemoteIpAddress;
    return Results.Ok(new
    {
        remoteIp = FormatIp(remote),
        xForwardedFor = ctx.Request.Headers["X-Forwarded-For"].ToString(),
        xRealIp = ctx.Request.Headers["X-Real-IP"].ToString(),
        xForwardedProto = ctx.Request.Headers["X-Forwarded-Proto"].ToString(),
        host = ctx.Request.Host.ToString(),
        path = ctx.Request.Path.ToString()
    });
});

app.MapGet("/api/v1/hello", () => Results.Ok(new
{
    message = "hello from backend"
}));

app.Run();

static string? FormatIp(IPAddress? ip)
{
    if (ip is null)
        return null;
    if (ip.IsIPv4MappedToIPv6)
        ip = ip.MapToIPv4();
    return ip.ToString();
}

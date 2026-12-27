using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Veil.Server;

var builder = WebApplication.CreateBuilder(args);

// Bind from appsettings.json section "Veil" + optional inline overrides.
builder.Services.AddVeil(builder.Configuration);
// Example of code-level override (uncomment as needed):
// builder.Services.AddVeil(o =>
// {
//     o.Path = "/api/v1/stream";
//     o.Token = builder.Configuration["Veil:Token"] ?? "dev-change-me";
//     o.AllowedTargets = ["127.0.0.1:22", "127.0.0.1:3306"];
// });

// Restore real client IP / scheme when sitting behind nginx (or any reverse proxy).
// Nginx already sends X-Real-IP + X-Forwarded-For + X-Forwarded-Proto.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

    // Trust local reverse proxy (nginx on same host). Clear defaults then allow loopback.
    // If nginx is on another machine, add: options.KnownProxies.Add(IPAddress.Parse("x.x.x.x"));
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownProxies.Add(IPAddress.Loopback);
    options.KnownProxies.Add(IPAddress.IPv6Loopback);

    // One hop: client → nginx → kestrel
    options.ForwardLimit = 1;
});

builder.Services.AddLogging(l => l.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "HH:mm:ss ";
}));

var app = builder.Build();

// MUST run before UseVeil / auth / anything that reads RemoteIpAddress.
app.UseForwardedHeaders();

// Required before any WebSocket endpoint / middleware.
app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

// Option A — middleware (path taken from VeilOptions.Path)
app.UseVeil();

// Option B — endpoint routing (alternative to UseVeil; don't enable both for same path)
// app.MapVeil();

app.MapGet("/", () => Results.Ok(new
{
    service = "demo-api",
    status = "ok"
}));

app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.Run();

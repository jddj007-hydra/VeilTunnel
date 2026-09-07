using Veil.Server;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddVeil(builder.Configuration);

builder.Services.AddLogging(l => l.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "HH:mm:ss ";
}));

var app = builder.Build();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

app.UseVeil();

// Liveness only. Do not put business APIs here — this process is the tunnel lifespan.
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.Logger.LogInformation(
    "Veil.Sidecar up; veilPath={Path} (tunnel-only, no reverse proxy)",
    builder.Configuration["Veil:Path"] ?? "/api/v1/stream");

app.Run();

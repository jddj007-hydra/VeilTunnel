using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using Veil.Relay;
using Veil.Server.Relay;

string? explicitConfig = null;
var hostArgs = new List<string>(args.Length);
for (var i = 0; i < args.Length; i++)
{
    if ((args[i] is "--config" or "-c") && i + 1 < args.Length)
    {
        explicitConfig = args[++i];
        continue;
    }

    if (args[i] is "-h" or "--help")
    {
        Console.WriteLine(
"""
Veil.Relay — Mode D public reverse tunnel relay

Usage:
  veil-relay [--config /path/to/relay.json] [--urls http://127.0.0.1:18090]

Config hot-reloads automatically when appsettings.json (or --config file) is edited.
""");
        return;
    }

    hostArgs.Add(args[i]);
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = hostArgs.ToArray(),
    ContentRootPath = AppContext.BaseDirectory
});

if (!string.IsNullOrWhiteSpace(explicitConfig))
{
    // Replace default appsettings.json so explicit --config never inherits sample sites/users.
    builder.Configuration.Sources.Clear();
    builder.Configuration
        .AddJsonFile(Path.GetFullPath(explicitConfig), optional: false, reloadOnChange: true)
        .AddEnvironmentVariables()
        .AddCommandLine(hostArgs.ToArray());
}

builder.Services.AddVeilRelay(builder.Configuration);

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.ForwardLimit = 1;
});

builder.Services.AddLogging(l => l.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-dd HH:mm:ss ";
}));

var app = builder.Build();

var opts = app.Services.GetRequiredService<IOptions<VeilRelayOptions>>().Value;
FallbackProxy? fallbackProxy = null;
if (!string.IsNullOrWhiteSpace(opts.FallbackUrl))
{
    fallbackProxy = new FallbackProxy(opts.FallbackUrl, app.Logger);
    app.Lifetime.ApplicationStopping.Register(fallbackProxy.Dispose);
}

app.UseForwardedHeaders();
app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(25)
});

app.UseVeilRelay();

if (opts.ExposeHealthEndpoint)
    app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

if (fallbackProxy is null)
{
    app.MapVeilRelayAdmin();
}
else
{
    // Always keep the admin route wired so hot-reloaded AdminToken takes effect
    // without forwarding Authorization headers to the decoy site.
    app.MapVeilRelayAdmin(whenDisabled: fallbackProxy.ForwardAsync);

    // Unrestricted catch-all pattern so file-like paths (/app.js, /favicon.ico) are forwarded too.
    app.MapFallback("{*path}", ctx => fallbackProxy.ForwardAsync(ctx));
}

app.Logger.LogInformation(
    "Veil.Relay up; path={Path}, sites={Sites}, users={Users}, admin={Admin}, health={Health}, fallback={Fallback}",
    opts.Path,
    opts.Sites.Count,
    opts.Users.Count,
    string.IsNullOrWhiteSpace(opts.AdminToken) ? "disabled" : opts.AdminPath,
    opts.ExposeHealthEndpoint,
    fallbackProxy is null ? "disabled" : fallbackProxy.BaseUri.ToString());

if (!app.Environment.IsDevelopment())
{
    if (opts.Sites.Any(s => string.IsNullOrWhiteSpace(s.Token) || s.Token.Contains("change-me", StringComparison.OrdinalIgnoreCase)) ||
        opts.Users.Any(u => string.IsNullOrWhiteSpace(u.Token) || u.Token.Contains("change-me", StringComparison.OrdinalIgnoreCase)))
    {
        app.Logger.LogWarning("One or more site/user tokens look like placeholder values. Replace them with long random secrets in production!");
    }
}

app.Run();

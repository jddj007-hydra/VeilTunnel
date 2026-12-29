using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Veil.Server.Relay;

/// <summary>
/// DI and pipeline registration helpers for Mode D (Reverse Relay).
/// </summary>
public static class VeilRelayExtensions
{
    public static IServiceCollection AddVeilRelay(
        this IServiceCollection services,
        Action<VeilRelayOptions>? configure = null)
    {
        services.AddSingleton<VeilRelayRegistry>();
        services.AddHostedService<MeshPublisher>();
        services.AddHostedService<NativeRelayService>();
        var builder = services.AddOptions<VeilRelayOptions>();
        if (configure is not null)
            builder.Configure(configure);
        return services;
    }

    public static IServiceCollection AddVeilRelay(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = VeilRelayOptions.SectionName)
    {
        services.AddSingleton<VeilRelayRegistry>();
        services.AddHostedService<MeshPublisher>();
        services.AddHostedService<NativeRelayService>();
        services.Configure<VeilRelayOptions>(configuration.GetSection(sectionName));
        return services;
    }

    public static IApplicationBuilder UseVeilRelay(this IApplicationBuilder app)
        => app.UseMiddleware<VeilRelayMiddleware>();

    public static IEndpointConventionBuilder MapVeilRelay(
        this IEndpointRouteBuilder endpoints,
        string? path = null)
    {
        var opts = endpoints.ServiceProvider.GetService<IOptions<VeilRelayOptions>>();
        var resolvedPath = path ?? opts?.Value.Path ?? "/api/v1/stream";

        return endpoints.Map(resolvedPath, async context =>
        {
            var options = context.RequestServices.GetRequiredService<IOptionsMonitor<VeilRelayOptions>>();
            var registry = context.RequestServices.GetRequiredService<VeilRelayRegistry>();
            var logger = context.RequestServices.GetRequiredService<ILogger<VeilRelayMiddleware>>();

            var handler = new VeilRelayMiddleware(
                _ => Task.CompletedTask,
                options,
                registry,
                logger,
                enforcePath: false);

            await handler.InvokeMatchedAsync(context).ConfigureAwait(false);
        });
    }

    /// <summary>
    /// Maps the optional JSON site status endpoint (default: /admin/sites).
    /// Returns 404 when <see cref="VeilRelayOptions.AdminToken"/> is empty;
    /// requires <c>Authorization: Bearer &lt;AdminToken&gt;</c> when set.
    /// </summary>
    public static IEndpointConventionBuilder MapVeilRelayAdmin(
        this IEndpointRouteBuilder endpoints,
        string? path = null,
        Func<HttpContext, Task>? whenDisabled = null)
    {
        var opts = endpoints.ServiceProvider.GetService<IOptions<VeilRelayOptions>>();
        var resolvedPath = path ?? opts?.Value.AdminPath ?? "/admin/sites";

        return endpoints.MapGet(resolvedPath, async (
            HttpContext ctx,
            IOptionsMonitor<VeilRelayOptions> monitor,
            VeilRelayRegistry registry) =>
        {
            var current = monitor.CurrentValue;
            if (string.IsNullOrWhiteSpace(current.AdminToken))
            {
                if (whenDisabled is not null)
                {
                    await whenDisabled(ctx).ConfigureAwait(false);
                    return;
                }
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            var authHeader = ctx.Request.Headers.Authorization.FirstOrDefault();
            if (!VeilRelayAuth.VerifyBearerToken(authHeader, current.AdminToken))
            {
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }

            await Results.Ok(registry.GetSnapshot(current)).ExecuteAsync(ctx).ConfigureAwait(false);
        });
    }
}

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Veil.Server;

/// <summary>
/// DI + pipeline registration helpers.
/// </summary>
public static class VeilExtensions
{
    /// <summary>
    /// Register Veil options and shared services. Call once in service configuration.
    /// </summary>
    public static IServiceCollection AddVeil(
        this IServiceCollection services,
        Action<VeilOptions>? configure = null)
    {
        services.AddSingleton<VeilSessionGate>();
        var builder = services.AddOptions<VeilOptions>();
        if (configure is not null)
            builder.Configure(configure);
        return services;
    }

    /// <summary>
    /// Bind options from configuration section (default: "Veil").
    /// </summary>
    public static IServiceCollection AddVeil(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = VeilOptions.SectionName)
    {
        services.AddSingleton<VeilSessionGate>();
        services.Configure<VeilOptions>(configuration.GetSection(sectionName));
        return services;
    }

    /// <summary>
    /// Middleware style: <c>app.UseVeil();</c>
    /// Requires <c>app.UseWebSockets()</c> earlier in the pipeline.
    /// Path is read from <see cref="VeilOptions.Path"/>.
    /// </summary>
    public static IApplicationBuilder UseVeil(this IApplicationBuilder app)
    {
        return app.UseMiddleware<VeilMiddleware>();
    }

    /// <summary>
    /// Minimal API / endpoint routing style: <c>app.MapVeil();</c>
    /// Prefer either <see cref="UseVeil"/> <em>or</em> <see cref="MapVeil"/>, not both on the same path.
    /// </summary>
    public static IEndpointConventionBuilder MapVeil(
        this IEndpointRouteBuilder endpoints,
        string? path = null)
    {
        var opts = endpoints.ServiceProvider.GetService<IOptions<VeilOptions>>();
        var resolvedPath = path ?? opts?.Value.Path ?? "/api/v1/stream";

        return endpoints.Map(resolvedPath, async context =>
        {
            var options = context.RequestServices.GetRequiredService<IOptionsMonitor<VeilOptions>>();
            var logger = context.RequestServices.GetRequiredService<ILogger<VeilMiddleware>>();
            var gate = context.RequestServices.GetRequiredService<VeilSessionGate>();

            // Path already matched by endpoint routing — skip path filter.
            var handler = new VeilMiddleware(
                _ => Task.CompletedTask,
                options,
                logger,
                gate,
                enforcePath: false);

            await handler.InvokeMatchedAsync(context).ConfigureAwait(false);
        });
    }
}

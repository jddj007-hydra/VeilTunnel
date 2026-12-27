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
    /// Bind options from the configuration section (default: "Veil").
    /// An explicit AllowedTargets list replaces the built-in targets. Multiple
    /// providers are merged by IConfiguration before options are bound.
    /// </summary>
    public static IServiceCollection AddVeil(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = VeilOptions.SectionName)
    {
        services.AddSingleton<VeilSessionGate>();
        var section = configuration.GetSection(sectionName);
        services.AddOptions<VeilOptions>()
            .Configure(options =>
            {
                // The binder appends to an initialized List<T>. Keep the built-in
                // targets only if the operator omitted the key entirely. Check
                // children on each reload so that an explicit [] also takes effect.
                if (section.GetChildren().Any(child => child.Key.Equals(
                        nameof(VeilOptions.AllowedTargets), StringComparison.OrdinalIgnoreCase)))
                    options.AllowedTargets.Clear();
            })
            .Bind(section);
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

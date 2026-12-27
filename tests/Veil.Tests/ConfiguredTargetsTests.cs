using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Veil.Server;
using Xunit;

namespace Veil.Tests;

public sealed class ConfiguredTargetsTests
{
    private static ServiceProvider Bind(IConfiguration config)
    {
        var services = new ServiceCollection();
        services.AddVeil(config, "Custom");
        return services.BuildServiceProvider();
    }

    [Theory]
    [InlineData("{}", "127.0.0.1:22,localhost:22,[::1]:22")]
    [InlineData("""{"AllowedTargets":[]}""", "")]
    [InlineData("""{"AllowedTargets":null}""", "")]
    [InlineData("""{"allowedTargets":["127.0.0.1:9022"]}""", "127.0.0.1:9022")]
    [InlineData("""{"AllowedTargets":["localhost:80","localhost:81"]}""", "localhost:80,localhost:81")]
    public void ExplicitListReplacesDefaults(string section, string expected)
    {
        using var json = new MemoryStream(Encoding.UTF8.GetBytes("{\"Custom\":" + section + "}"));
        var config = new ConfigurationBuilder().AddJsonStream(json).Build();
        using var services = Bind(config);
        var options = services.GetRequiredService<IOptions<VeilOptions>>().Value;
        Assert.Equal(expected, string.Join(",", options.AllowedTargets));
    }

    [Fact]
    public void LayeredProvidersRetainUnchangedIndicesWithoutAppendingBuiltIns()
    {
        using var defaults = new MemoryStream(Encoding.UTF8.GetBytes(
            """{"Custom":{"AllowedTargets":["localhost:9100","localhost:9200"]}}"""));
        var config = new ConfigurationBuilder()
            .AddJsonStream(defaults)
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Custom:AllowedTargets:0"] = "localhost:9022" })
            .Build();
        using var services = Bind(config);
        var options = services.GetRequiredService<IOptions<VeilOptions>>().Value;
        Assert.Equal(new[] { "localhost:9022", "localhost:9200" }, options.AllowedTargets);
    }

    [Fact]
    public void ReloadRebindsToCurrentTargets()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        using var services = Bind(config);
        var monitor = services.GetRequiredService<IOptionsMonitor<VeilOptions>>();
        Assert.Equal(3, monitor.CurrentValue.AllowedTargets.Count);
        config["Custom:AllowedTargets:0"] = "127.0.0.1:9022";
        config.Reload();
        Assert.Equal("127.0.0.1:9022", Assert.Single(monitor.CurrentValue.AllowedTargets));
        config["Custom:AllowedTargets:0"] = "127.0.0.1:8080";
        config.Reload();
        Assert.Equal("127.0.0.1:8080", Assert.Single(monitor.CurrentValue.AllowedTargets));
    }
}

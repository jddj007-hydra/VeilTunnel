using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace Veil.Tests;

public class GatewayCheckTests
{
    [Fact]
    public void LinuxDependencyMustBeExecutable()
    {
        if (!OperatingSystem.IsLinux()) return;
        var file = Path.GetTempFileName();
        try
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Assert.False(Veil.Client.Core.InterfaceCommand.Executable(file));
            Assert.True(Veil.Client.Core.InterfaceCommand.Executable(Environment.ProcessPath!));
        }
        finally { File.Delete(file); }
    }

    // Run the actual entry points. Calling the shared check directly would miss a
    // malformed command falling through to the client or the long-running agent.
    private static async Task<(int Code, JsonElement Report)> Run(string exe, params string[] args)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = AppContext.BaseDirectory,
            // In the test output, hosting dependencies are supplied by the
            // test project's ASP.NET Core shared framework.
            ArgumentList = { "exec", "--runtimeconfig", "Veil.Tests.runtimeconfig.json",
                "--depsfile", "Veil.Tests.deps.json", exe + ".dll" }
        };
        foreach (var key in start.Environment.Keys.Where(k =>
                     k.StartsWith("VeilAgent__", StringComparison.OrdinalIgnoreCase)).ToArray())
            start.Environment.Remove(key);
        if (args.Length == 1) start.Environment["VeilAgent__Enabled"] = "false";
        // The diagnostics are read-only, even in a service environment.
        start.Environment["VEIL_LOG"] = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".log");
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15)); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        Assert.False(File.Exists(start.Environment["VEIL_LOG"]));
        Assert.DoesNotContain("fixture-secret", await stderr);
        Assert.DoesNotContain("fixture-secret", await stdout);
        Assert.False(string.IsNullOrWhiteSpace(await stdout), $"No diagnostic, exit code {process.ExitCode}");
        using var json = JsonDocument.Parse(await stdout);
        return (process.ExitCode, json.RootElement.Clone());
    }

    [Theory]
    [InlineData("veil", "net-check")]
    [InlineData("veil", "net-status")]
    [InlineData("veil-agent", "net-check")]
    [InlineData("veil-agent", "net-status")]
    public async Task MissingArgumentsReturnOneDiagnosticAndExit(string exe, string command)
    {
        var (code, report) = await Run(exe, command);
        Assert.Equal(2, code);
        Assert.Equal(command, report.GetProperty("command").GetString());
        Assert.False(report.GetProperty("ready").GetBoolean());
        Assert.Equal("arguments", report.GetProperty("stage").GetString());
    }

    [Theory]
    [InlineData("veil")]
    [InlineData("veil-agent")]
    public async Task ChecksOnlyActiveNetworkSettingsWithoutRevealingCredentials(string exe)
    {
        var path = Path.GetTempFileName();
        var config = exe == "veil" ? """
            {"nodes":{
              "disabled":{"enabled":false,"token":"<user-secret>","server":"tls://relay.example.com:443"},
              "ssh":{"server":"wss://test.invalid","token":"fixture-secret","local":2222},
              "gateway":{"server":"tls://test.invalid:443","site":"lab","token":"fixture-secret",
                "remote":"net://test","e2eToken":"fixture-secret-2",
                "veilNet":{"interface":"vcheck98","address":"10.88.98.1","peer":"10.88.98.2"}}
            }}
            """ : """
            {"VeilAgent":{"RelayUrl":"tls://test.invalid:443","SiteId":"lab","Token":"fixture-secret",
              "AllowedTargets":["net://test"],"E2eToken":"fixture-secret-2",
              "VeilNet":{"Interface":"vcheck98","Address":"10.88.98.1","Peer":"10.88.98.2"}}}
            """;
        try
        {
            await File.WriteAllTextAsync(path, config);
            var (code, report) = await Run(exe, "net-check", "--config", path);
            Assert.Equal(report.GetProperty("driver").GetBoolean() ? 0 : 3, code);
            var nic = Assert.Single(report.GetProperty("interfaces").EnumerateArray());
            Assert.Equal("vcheck98", nic.GetProperty("name").GetString());
            Assert.Equal(JsonValueKind.Null, nic.GetProperty("active").ValueKind);

            var (status, view) = await Run(exe, "--config", path, "net-status");
            Assert.Equal(code == 0 ? 4 : 3, status);
            Assert.False(view.GetProperty("interfaces")[0].GetProperty("active").GetBoolean());

            // A JSON escape hides the placeholder from a raw substring check.
            await File.WriteAllTextAsync(path, config.Replace("fixture-secret-2", @"\u003cprivate-e2e-secret>"));
            var (invalid, error) = await Run(exe, "net-check", "--config", path);
            Assert.Equal(2, invalid);
            Assert.Equal("configuration", error.GetProperty("stage").GetString());
        }
        finally { File.Delete(path); }
    }
}

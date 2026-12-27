using System.Net.NetworkInformation;
using System.Text.Json;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// Output is an allowlist. Never print raw exceptions, node JSON or credentials.
internal static class GatewayCheck
{
    // Inspect the effective values after defaults, files and environment overrides.
    // A disabled client node or a comment may still contain the sample settings.
    internal static void CheckSettings(Uri relay, string[] additional, string? stun, params string[] secrets)
    {
        if (RelayPolicy.Endpoints(relay, additional).Any(u =>
                u.Host.Equals("relay.example.com", StringComparison.OrdinalIgnoreCase)) ||
            stun == "192.0.2.10:3478" || (stun != null && StunBinding.Server(stun) == null) ||
            secrets.Any(s => s.Trim() is "<private-e2e-secret>" or "<site-secret>" or "<user-secret>"))
            throw new ArgumentException();
    }

    // Reserve the diagnostic verbs even with malformed arguments. Never let
    // them fall through to a service start or a client node with the same name.
    internal static int? TryRun(string[] args, Func<string, VeilNetOptions[]> read)
    {
        if (args is ["--config" or "-c", var file, "net-check" or "net-status", ..])
            args = [args[2], "--config", file, .. args[3..]];
        if (args is not ["net-check" or "net-status", ..]) return null;
        var command = args[0];
        string stage = "arguments";
        try
        {
            if (args is not [_, "--config" or "-c", var path] || string.IsNullOrWhiteSpace(path))
                throw new ArgumentException();
            stage = "file";
            if (!File.Exists(path)) throw new FileNotFoundException();
            stage = "configuration";
            var plans = read(path);
            if (plans.Length == 0) throw new ArgumentException();
            VeilNetPlan.ValidateGroup(plans);
            stage = "device";
            bool driver = OperatingSystem.IsWindows()
                ? File.Exists(Path.Combine(AppContext.BaseDirectory, "wintun.dll"))
                : OperatingSystem.IsLinux() && File.Exists("/dev/net/tun") &&
                    new[] { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" }.Any(File.Exists);
            bool helper = QuicDatagramLink.Available;
            var devices = command == "net-status" ? NetworkInterface.GetAllNetworkInterfaces() : [];
            var interfaces = plans.Select(p => new
            {
                name = p.Interface,
                configured = p.Address,
                active = command == "net-status" ? devices.Any(n =>
                    n.Name.Equals(p.Interface, StringComparison.OrdinalIgnoreCase) &&
                    n.OperationalStatus is OperationalStatus.Up or OperationalStatus.Unknown &&
                    n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == p.Address)) : (bool?)null
            }).ToArray();
            bool ready = driver && (helper || !plans.Any(p => p.Datagrams));
            Console.WriteLine(JsonSerializer.Serialize(new { command, driver, helper, ready, interfaces }));
            return !ready ? 3 : interfaces.Any(i => i.active == false) ? 4 : 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { command, ready = false, stage, error = ex.GetType().Name }));
            return stage == "device" ? 3 : 2;
        }
    }
}

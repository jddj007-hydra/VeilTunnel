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
    internal static int Run(string command, string path, Func<VeilNetOptions[]> read)
    {
        string stage = "file";
        try
        {
            var raw = File.ReadAllText(path);
            if (new[] { "<private-e2e-secret>", "<site-secret>", "<user-secret>",
                "relay.example.com", "192.0.2.10:3478" }.Any(raw.Contains))
                throw new ArgumentException();
            stage = "configuration";
            var plans = read();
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

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class DirectIpv6
{
    // Automatic discovery is opt-in and excludes local, mapped and transition addresses.
    internal static bool Public(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetworkV6 || ip.ScopeId != 0) return false;
        var b = ip.GetAddressBytes();
        return (b[0] & 0xe0) == 0x20 && b is not ([0x20, 2, ..] or
            [0x20, 1, 0x0d, 0xb8, ..] or [0x20, 1, 0, ..] or [0x3f, 0xff, ..]);
    }

    internal static string? Local()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Select(a => a.Address).FirstOrDefault(Public)?.ToString();
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException or SocketException)
        {
            return null;
        }
    }
}

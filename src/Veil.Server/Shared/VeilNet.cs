using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

public sealed class VeilNetOptions
{
    public string Interface { get; set; } = "veil0";
    public string Address { get; set; } = "";
    public string Peer { get; set; } = "";
    public string[] LocalSubnets { get; set; } = [];
    public string[] RemoteSubnets { get; set; } = [];
    public int Mtu { get; set; } = 1120;
    public int SendQueueCapacity { get; set; } = 128;
    public int SendRateKbps { get; set; }
    public bool EnableRelayBurstWait { get; set; }
    public int InterfaceHoldSeconds { get; set; }
    /// <summary>
    /// Optional IPv4 route metric (0..10000) applied to RemoteSubnets (e.g. 500 so WG Mesh metric 42 stays preferred).
    /// </summary>
    public int RouteMetric { get; set; }
    internal DeviceSlot Slot { get; } = new();
    public bool DynamicRoutes { get; set; }
    public bool Datagrams { get; set; }
}

internal sealed class VeilNetPlan
{
    private readonly record struct Prefix(uint Network, uint Mask)
    {
        internal bool Matches(uint ip) => (ip & Mask) == Network;
        internal bool Host(uint ip) => Matches(ip) &&
            (Mask >= 0xfffffffe || (ip != Network && ip != (Network | ~Mask)));
        internal static Prefix Parse(string text)
        {
            var pair = text.Split('/');
            if (pair.Length != 2 || !int.TryParse(pair[1], out int bits) || bits is < 8 or > 32 ||
                bits.ToString() != pair[1]) throw new ArgumentException($"Invalid private CIDR: {text}");
            uint ip = Private(pair[0]), mask = uint.MaxValue << (32 - bits);
            if ((ip & mask) != ip || !IsPrivate(ip | ~mask))
                throw new ArgumentException($"Noncanonical or public CIDR: {text}");
            return new Prefix(ip, mask);
        }
        private static bool IsPrivate(uint ip) =>
            ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8;
        internal static uint Private(string text)
        {
            if (!IPAddress.TryParse(text, out var ip) || ip.ToString() != text || ip.GetAddressBytes().Length != 4)
                throw new ArgumentException($"Invalid virtual address: {text}");
            uint value = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
            return IsPrivate(value) ? value : throw new ArgumentException("VeilNet requires private IPv4 addresses");
        }
    }

    private readonly Prefix[] _local, _remote;
    private readonly string _name, _address;
    private readonly string[] _routes;
    internal int Mtu { get; }
    internal int SendQueueCapacity { get; }
    internal int SendRateKbps { get; }
    internal bool EnableRelayBurstWait { get; }
    internal int RouteMetric { get; }
    internal string Contract { get; }
    internal string Expected { get; }
    private readonly VeilNetOptions _policy;
    internal string Announcement => _policy.DynamicRoutes
        ? $"routes/1|{Mtu}|{_address}|{_policy.Peer}|{string.Join(',', _policy.LocalSubnets)}"
        : Contract;
    internal string Confirmation => _policy.DynamicRoutes ? Announcement : "veilnet/1";

    // The policy never becomes the active routing table. Rebuild it from the
    // authenticated peer's exports on every connection, including empty exports.
    internal VeilNetPlan? Negotiate(string? message, bool confirmation = false)
    {
        if (!_policy.DynamicRoutes)
            return message == (confirmation ? "veilnet/1" : Expected) ? this : null;
        if (message is not { Length: > 0 and <= 512 }) return null;
        var parts = message.Split('|');
        if (parts.Length != 5 || parts[0] != "routes/1" || parts[1] != Mtu.ToString() ||
            parts[2] != _policy.Peer || parts[3] != _address) return null;
        string[] exports = parts[4].Length == 0 ? [] : parts[4].Split(',');
        if (exports.Length > 16) return null;
        try
        {
            foreach (var subnet in exports)
            {
                var route = Prefix.Parse(subnet);
                if (!_remote.Skip(1).Any(p => p.Mask <= route.Mask && p.Matches(route.Network))) return null;
            }
            return new VeilNetPlan(new VeilNetOptions
            {
                Interface = _name, Address = _address, Peer = _policy.Peer, Mtu = Mtu,
                LocalSubnets = _policy.LocalSubnets, RemoteSubnets = exports,
                SendQueueCapacity = SendQueueCapacity, SendRateKbps = SendRateKbps,
                EnableRelayBurstWait = EnableRelayBurstWait,
                InterfaceHoldSeconds = _policy.InterfaceHoldSeconds,
                RouteMetric = _policy.RouteMetric, Datagrams = _policy.Datagrams, DynamicRoutes = true
            });
        }
        catch (ArgumentException) { return null; }
    }

    // A site's LAN can be exported to several neighbors. Interface addresses
    // and all possible imported destinations must have exactly one owner.
    internal static void ValidateGroup(IEnumerable<VeilNetOptions> options)
    {
        var plans = options.Select(o => new VeilNetPlan(o)).ToArray();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var claimed = new List<Prefix>();
        var lans = plans.SelectMany(p => p._local.Skip(1)).ToArray();
        foreach (var plan in plans)
        {
            if (!names.Add(plan._name)) throw new ArgumentException("Duplicate VeilNet interface");
            foreach (var prefix in plan._remote.Append(plan._local[0]))
            {
                if (claimed.Concat(lans).Any(p => p.Matches(prefix.Network) || prefix.Matches(p.Network)))
                    throw new ArgumentException("Overlapping VeilNet peer destinations");
                claimed.Add(prefix);
            }
        }
    }

    internal VeilNetPlan(VeilNetOptions o)
    {
        if (o.InterfaceHoldSeconds is < 0 or > 30)
            throw new ArgumentException("InterfaceHoldSeconds must be 0..30");
        if (o.SendQueueCapacity is < 8 or > 512)
            throw new ArgumentException("SendQueueCapacity must be 8..512");
        if (o.SendRateKbps != 0 && o.SendRateKbps is < 64 or > 10_000_000)
            throw new ArgumentException("SendRateKbps must be 0 or 64..10000000");
        if (o.RouteMetric is < 0 or > 10000)
            throw new ArgumentException("RouteMetric must be 0..10000");
        SendQueueCapacity = o.SendQueueCapacity;
        SendRateKbps = o.SendRateKbps;
        EnableRelayBurstWait = o.EnableRelayBurstWait;
        RouteMetric = o.RouteMetric;
        _policy = o;
        InterfaceCommand.CheckName(o.Interface);
        if (o.Mtu is < 576 or > 1150 || o.LocalSubnets is not { Length: <= 16 } ||
            o.RemoteSubnets is not { Length: <= 16 }) throw new ArgumentException("Invalid MTU or subnet count");
        _name = o.Interface;
        _address = o.Address;
        Mtu = o.Mtu;
        _local = [new(Prefix.Private(o.Address), uint.MaxValue), .. o.LocalSubnets.Select(Prefix.Parse)];
        _remote = [new(Prefix.Private(o.Peer), uint.MaxValue), .. o.RemoteSubnets.Select(Prefix.Parse)];
        var all = _local.Concat(_remote).ToArray();
        for (var i = 0; i < all.Length; i++)
            foreach (var other in all.Skip(i + 1))
                if (all[i].Matches(other.Network) || other.Matches(all[i].Network))
                    throw new ArgumentException("Overlapping VeilNet networks");
        _routes = [o.Peer + "/32", .. o.RemoteSubnets];
        string left = o.Address + "," + string.Join(',', o.LocalSubnets.Order(StringComparer.Ordinal));
        string right = o.Peer + "," + string.Join(',', o.RemoteSubnets.Order(StringComparer.Ordinal));
        Contract = $"{Mtu}|{left}|{right}";
        Expected = $"{Mtu}|{right}|{left}";
    }

    // Check both directions. No IP source routing (IHL must be five), padding or oversized packets.
    internal bool Allows(ReadOnlySpan<byte> packet, bool inbound)
    {
        if (packet.Length < 20 || packet.Length > Mtu || packet[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length || packet[8] == 0) return false;
        uint src = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        uint dst = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
        return Contains(inbound ? _remote : _local, src) && Contains(inbound ? _local : _remote, dst);
    }

    private static bool Contains(Prefix[] networks, uint address)
    {
        foreach (var n in networks) if (n.Host(address)) return true;
        return false;
    }

    internal async Task<IPacketDevice> OpenAsync(CancellationToken ct)
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.Name.Equals(_name, StringComparison.OrdinalIgnoreCase))
                throw new IOException($"Interface {_name} already exists");
            foreach (var a in nic.GetIPProperties().UnicastAddresses)
            {
                var raw = a.Address.GetAddressBytes();
                if (raw.Length != 4) continue;
                uint ip = BinaryPrimitives.ReadUInt32BigEndian(raw);
                var mask = a.PrefixLength == 0 ? 0 : uint.MaxValue << (32 - a.PrefixLength);
                var connected = new Prefix(ip & mask, mask);
                if (connected.Matches(_local[0].Network) ||
                    _remote.Any(r => r.Matches(ip) || connected.Matches(r.Network)))
                    throw new IOException("VeilNet conflicts with an existing local IPv4 address");
            }
        }
        IPacketDevice dev = OperatingSystem.IsWindows() ? new WindowsTun(_name) : new LinuxTun(_name);
        try
        {
            if (OperatingSystem.IsWindows() && dev is WindowsTun win)
            {
                string id = win.Index.ToString();
                Task Net(params string[] args) => InterfaceCommand.Execute(
                    Path.Combine(Environment.SystemDirectory, "netsh.exe"), ct, ["interface", "ipv4", .. args, "store=active"]);
                await Net("set", "subinterface", id, $"mtu={Mtu}");
                await Net("add", "address", $"name={id}", $"address={_address}", "mask=255.255.255.255");
                // netsh returns while Windows still has a tentative address.
                // Do not publish a usable session until DAD has completed.
                for (int i = 0; ; i++)
                {
                    var adapter = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => n.Name.Equals(_name, StringComparison.OrdinalIgnoreCase));
                    var local = adapter?.GetIPProperties().UnicastAddresses
                        .FirstOrDefault(a => a.Address.ToString() == _address);
                    if (adapter?.OperationalStatus == OperationalStatus.Up &&
                        local?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred) break;
                    if (i == 80 || local?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate)
                        throw new IOException($"Wintun {_name} is not ready ({adapter?.OperationalStatus}, {local?.DuplicateAddressDetectionState})");
                    await Task.Delay(100, ct);
                }
                var peerRoute = _policy.Peer + "/32";
                foreach (var prefix in _routes)
                {
                    if (RouteMetric > 0 && prefix != peerRoute)
                        await Net("add", "route", $"prefix={prefix}", $"interface={id}", "nexthop=0.0.0.0", $"metric={RouteMetric}");
                    else
                        await Net("add", "route", $"prefix={prefix}", $"interface={id}", "nexthop=0.0.0.0");
                }
            }
            else
            {
                string ip = InterfaceCommand.IpTool ?? throw new IOException("VeilNet requires an executable ip tool");
                await InterfaceCommand.Execute(ip, ct, "link", "set", "dev", _name, "mtu", Mtu.ToString(), "up");
                await InterfaceCommand.Execute(ip, ct, "-4", "addr", "add", _address + "/32", "dev", _name);
                var peerRoute = _policy.Peer + "/32";
                foreach (var prefix in _routes)
                {
                    if (RouteMetric > 0 && prefix != peerRoute)
                        await InterfaceCommand.Execute(ip, ct, "-4", "route", "add", prefix, "dev", _name, "src", _address, "metric", RouteMetric.ToString());
                    else
                        await InterfaceCommand.Execute(ip, ct, "-4", "route", "add", prefix, "dev", _name, "src", _address);
                }
            }
            return dev;
        }
        catch { dev.Dispose(); throw; }
    }
}

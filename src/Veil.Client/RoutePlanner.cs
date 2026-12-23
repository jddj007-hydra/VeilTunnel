namespace Veil.Client;

internal enum RouteMode { Auto, DirectOnly, RelayOnly, PreferDirect, PreferRelay }

internal sealed class RoutePlanner(ClientOptions options)
{
    private readonly string[] _paths = Candidates(options);
    private int _index;
    private int _ready;
    public bool Background => options.IsRelayMode && options.Mode != RouteMode.RelayOnly &&
        _paths.Length != 0 && options.ProbeIntervalSeconds > 0 && !string.IsNullOrWhiteSpace(options.E2eToken);
    public string? Current => _paths.Length == 0 ? null : _paths[Volatile.Read(ref _index)];
    public bool Warm => Volatile.Read(ref _ready) == 1;

    private static string[] Candidates(ClientOptions opt)
    {
        var paths = new List<string>();
        if (opt.QuicIpv6) paths.Add("ipv6");
        if (System.Net.IPAddress.TryParse(opt.QuicAddress, out var fixedIp)) paths.Add(fixedIp.ToString());
        foreach (var ip in opt.QuicAddresses.Take(8))
            if (System.Net.IPAddress.TryParse(ip, out var addr)) paths.Add(addr.ToString());
        if (opt.QuicStun != null && opt.QuicAddress == null) paths.Add("stun");
        return paths.Distinct().ToArray();
    }

    public void Record(string? attempted, bool success)
    {
        int index = Volatile.Read(ref _index);
        if (_paths.Length == 0 || attempted != _paths[index]) return;
        Volatile.Write(ref _ready, success ? 1 : 0);
        if (!success) Interlocked.CompareExchange(ref _index, (index + 1) % _paths.Length, index);
    }

    public static RouteMode Parse(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        null or "auto" => RouteMode.Auto,
        "direct-only" => RouteMode.DirectOnly,
        "relay-only" => RouteMode.RelayOnly,
        "prefer-direct" => RouteMode.PreferDirect,
        "prefer-relay" => RouteMode.PreferRelay,
        _ => throw new ArgumentException("Invalid connectionMode")
    };

    public bool Strict => options.Mode == RouteMode.DirectOnly;
    public bool TryDirect(TimeSpan pairing) => options.Mode switch
    {
        RouteMode.RelayOnly => false,
        RouteMode.Auto when Background => Warm,
        RouteMode.PreferRelay => pairing >= TimeSpan.FromMilliseconds(500),
        _ => true
    };
}

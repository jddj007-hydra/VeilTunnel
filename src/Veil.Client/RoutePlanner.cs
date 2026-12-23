namespace Veil.Client;

internal enum RouteMode { Auto, DirectOnly, RelayOnly, PreferDirect, PreferRelay }

internal sealed class RoutePlanner(ClientOptions options)
{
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
        RouteMode.PreferRelay => pairing >= TimeSpan.FromMilliseconds(500),
        _ => true
    };
}

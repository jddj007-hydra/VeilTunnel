#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class RelayPolicy
{
    internal static Uri[] Endpoints(Uri primary, string[] additional)
    {
        if (additional.Length == 0) return [primary];
        if (additional.Length > 3) throw new ArgumentException("At most four relays");
        var endpoints = new List<Uri>();
        foreach (var url in additional.Prepend(primary.AbsoluteUri))
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) ||
                (u.Scheme is not ("ws" or "wss") && !IsNative(u)) ||
                u.UserInfo.Length != 0 || u.Fragment.Length != 0 || endpoints.Contains(u) ||
                (primary.Scheme is "wss" or "tls" or "quic" && u.Scheme is "ws" or "tcp"))
                throw new ArgumentException("Invalid, duplicate or downgraded relay");
            endpoints.Add(u);
        }
        return endpoints.ToArray();
    }

    public static bool IsNative(Uri uri) => uri.Scheme is "tcp" or "tls" or "quic" &&
        uri.Port > 0 && uri.Host.Length > 0 && uri.AbsolutePath is "" or "/" &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    // Applied after relay authorization. Offers and choices always travel inside
    // the independent, token-authenticated E2E session, even on trusted LANs.
    public static bool CanCoordinate(Uri relay, string? token, bool insecure) =>
        !string.IsNullOrWhiteSpace(token) && (relay.Scheme is "ws" or "wss" || IsNative(relay)) &&
        (!insecure || relay.IsLoopback);
}

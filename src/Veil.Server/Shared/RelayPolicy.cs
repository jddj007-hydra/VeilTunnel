#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class RelayPolicy
{
    public static bool IsNative(Uri uri) => uri.Scheme is "tcp" or "tls" or "quic" &&
        uri.Port > 0 && uri.Host.Length > 0 && uri.AbsolutePath is "" or "/" &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    // Applied after relay authorization. Offers and choices always travel inside
    // the independent, token-authenticated E2E session, even on trusted LANs.
    public static bool CanCoordinate(Uri relay, string? token, bool insecure) =>
        !string.IsNullOrWhiteSpace(token) && (relay.Scheme is "ws" or "wss" || IsNative(relay)) &&
        (!insecure || relay.IsLoopback);
}

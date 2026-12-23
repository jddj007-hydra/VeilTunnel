#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

internal static class RelayPolicy
{
    // Applied after relay authorization. Offers and choices always travel inside
    // the independent, token-authenticated E2E session, even on trusted LANs.
    public static bool CanCoordinate(Uri relay, string? token, bool insecure) =>
        !string.IsNullOrWhiteSpace(token) && relay.Scheme is "ws" or "wss" &&
        (!insecure || relay.IsLoopback);
}

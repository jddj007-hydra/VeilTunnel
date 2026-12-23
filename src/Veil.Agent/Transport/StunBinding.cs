using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// RFC 8489 unauthenticated IPv4 Binding. Only a locally configured server can
// supply an observation. The observation is never treated as proof of identity.
internal static class StunBinding
{
    private const uint Cookie = 0x2112A442;

    internal static IPEndPoint? Server(string? value) =>
        value != null && IPEndPoint.TryParse(value, out var ep) && ep.AddressFamily == AddressFamily.InterNetwork &&
        ep.Port > 0 && ep.Address.GetAddressBytes()[0] is > 0 and < 224 ? ep : null;

    internal static bool Allowed(IPEndPoint ep, IPEndPoint server, bool loopbackRelay)
    {
        if (ep.AddressFamily != AddressFamily.InterNetwork || ep.Port < 1024 || ep.Equals(server)) return false;
        var ip = ep.Address.GetAddressBytes();
        // Permit isolated test networks only with matching local configuration.
        if (ip[0] == 127) return loopbackRelay && IPAddress.IsLoopback(server.Address);
        if (ip is [198, 18 or 19, _, _]) return server.Address.GetAddressBytes() is [198, 18 or 19, _, _];
        return ip is not ([0 or 10 or >= 224, ..] or [100, >= 64 and <= 127, ..] or
            [169, 254, ..] or [172, >= 16 and <= 31, ..] or [192, 168, ..] or
            [192, 0, 0 or 2, _] or [192, 88, 99, _] or [198, 51, 100, _] or [203, 0, 113, _]);
    }

    internal static async Task<IPEndPoint?> DiscoverAsync(Socket socket, IPEndPoint server, CancellationToken ct)
    {
        var request = new byte[20];
        request[1] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(4), Cookie);
        RandomNumberGenerator.Fill(request.AsSpan(8));
        var buf = new byte[2048];
        for (var i = 0; i < 2; i++)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(500);
            try
            {
                await socket.SendToAsync(request, SocketFlags.None, server, timeout.Token);
                while (true)
                {
                    var packet = await socket.ReceiveFromAsync(buf, SocketFlags.None, server, timeout.Token);
                    if (server.Equals(packet.RemoteEndPoint) &&
                        Parse(buf.AsSpan(0, packet.ReceivedBytes), request) is { } mapped)
                        return mapped;
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        }
        ct.ThrowIfCancellationRequested();
        return null;
    }

    internal static IPEndPoint? Parse(ReadOnlySpan<byte> data, ReadOnlySpan<byte> request)
    {
        if (data.Length < 20 || data.Length % 4 != 0 || data[0] != 1 || data[1] != 1 ||
            BinaryPrimitives.ReadUInt16BigEndian(data[2..]) != data.Length - 20 ||
            !data[4..20].SequenceEqual(request[4..20])) return null;

        IPEndPoint? mapped = null;
        Span<byte> ip = stackalloc byte[4];
        for (data = data[20..]; !data.IsEmpty;)
        {
            var type = BinaryPrimitives.ReadUInt16BigEndian(data);
            var length = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
            var next = 4 + ((length + 3) & ~3);
            if (next > data.Length) return null;
            if (type == 0x0020)
            {
                if (length != 8 || data[5] != 1 || mapped != null) return null;
                var port = BinaryPrimitives.ReadUInt16BigEndian(data[6..]) ^ (int)(Cookie >> 16);
                BinaryPrimitives.WriteUInt32BigEndian(ip, BinaryPrimitives.ReadUInt32BigEndian(data[8..]) ^ Cookie);
                mapped = new IPEndPoint(new IPAddress(ip), port);
            }
            data = data[next..];
        }
        return mapped;
    }
}

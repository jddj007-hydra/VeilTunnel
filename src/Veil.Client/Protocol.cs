using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace Veil.Client;

/// <summary>
/// Mirrors server framing. Kept local so the client has zero package dependency on Veil.Server.
/// </summary>
internal static class Protocol
{
    public const byte MsgOpen = 0x01;
    public const byte MsgStatus = 0x02;

    public const byte StatusOk = 0;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private sealed class OpenRequest
    {
        public string T { get; set; } = string.Empty;
    }

    public static byte[] EncodeOpen(string target)
    {
        var json = JsonSerializer.Serialize(new OpenRequest { T = target }, JsonOpts);
        var jsonBytes = Encoding.UTF8.GetBytes(json);
        if (jsonBytes.Length > ushort.MaxValue)
            throw new InvalidOperationException("Open payload too large.");

        var buf = new byte[1 + 2 + jsonBytes.Length];
        buf[0] = MsgOpen;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), (ushort)jsonBytes.Length);
        jsonBytes.CopyTo(buf, 3);
        return buf;
    }

    public static bool TryDecodeStatus(ReadOnlySpan<byte> data, out byte status, out string message)
    {
        status = 255;
        message = string.Empty;

        if (data.Length < 4 || data[0] != MsgStatus)
            return false;

        status = data[1];
        var len = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
        if (data.Length < 4 + len)
            return false;

        message = len == 0 ? string.Empty : Encoding.UTF8.GetString(data.Slice(4, len));
        return true;
    }
}

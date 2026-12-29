using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace Veil.Server;

/// <summary>
/// Binary framing used <em>inside</em> the encrypted tunnel.
///
/// Wire (WebSocket) order after HTTP upgrade:
///   1. Cleartext crypto handshake (see <see cref="Veil.Core.VeilCrypto"/>) — public keys only
///   2. All subsequent WS binary messages are AES-GCM sealed frames
///      whose plaintext is one of the structures below
///
/// Open (client → server plaintext):
///   [u8 type=0x01][u16be jsonLen][utf8 json]
///   json: { "t": "127.0.0.1:22" }
///
/// Status (server → client plaintext):
///   [u8 type=0x02][u8 status][u16be msgLen][utf8 msg]
///
/// Data: raw TCP bytes (no extra header) as sealed-frame plaintext.
/// </summary>
internal static class Protocol
{
    public const byte MsgOpen = 0x01;
    public const byte MsgStatus = 0x02;

    public const byte StatusOk = 0;
    public const byte StatusUnauthorized = 1;
    public const byte StatusBadRequest = 2;
    public const byte StatusForbidden = 3;
    public const byte StatusConnectFailed = 4;
    public const byte StatusBusy = 5;
    public const byte StatusError = 255;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public sealed class OpenRequest
    {
        /// <summary>Target host:port on the server side.</summary>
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

    public static bool TryDecodeOpen(ReadOnlySpan<byte> data, out OpenRequest? request, out string? error)
    {
        request = null;
        error = null;

        if (data.Length < 3 || data[0] != MsgOpen)
        {
            error = "invalid open frame";
            return false;
        }

        var len = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(1, 2));
        if (data.Length < 3 + len)
        {
            error = "truncated open frame";
            return false;
        }

        try
        {
            request = JsonSerializer.Deserialize<OpenRequest>(data.Slice(3, len), JsonOpts);
            if (request is null || string.IsNullOrWhiteSpace(request.T))
            {
                error = "missing target";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static byte[] EncodeStatus(byte status, string message = "")
    {
        message ??= string.Empty;
        var msgBytes = Encoding.UTF8.GetBytes(message);
        if (msgBytes.Length > ushort.MaxValue)
            msgBytes = msgBytes.AsSpan(0, ushort.MaxValue).ToArray();

        var buf = new byte[1 + 1 + 2 + msgBytes.Length];
        buf[0] = MsgStatus;
        buf[1] = status;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)msgBytes.Length);
        if (msgBytes.Length > 0)
            msgBytes.CopyTo(buf, 4);
        return buf;
    }

    public static bool TryDecodeStatus(ReadOnlySpan<byte> data, out byte status, out string message)
    {
        status = StatusError;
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

    /// <summary>
    /// Normalize "host:port" / "[ipv6]:port" for whitelist comparison.
    /// </summary>
    public static bool TryParseEndpoint(string input, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(input))
            return false;

        input = input.Trim();

        if (input.StartsWith('['))
        {
            var end = input.IndexOf(']');
            if (end <= 1 || end + 2 >= input.Length || input[end + 1] != ':')
                return false;
            host = input[1..end];
            return int.TryParse(input[(end + 2)..], out port) && port is > 0 and <= 65535;
        }

        var idx = input.LastIndexOf(':');
        if (idx <= 0 || idx == input.Length - 1)
            return false;

        host = input[..idx];
        return int.TryParse(input[(idx + 1)..], out port) && port is > 0 and <= 65535;
    }

    public static string FormatEndpoint(string host, int port)
        => host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
}

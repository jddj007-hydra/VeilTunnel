using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Binary framing and transcript-bound HMAC proofs for Veil direct and Reverse Relay protocols.
///
/// Direct frames (E2E between Client and Server/Agent):
///   0x01  Open   [0x01][u16be len][{"t":"127.0.0.1:3389"}]
///   0x02  Status [0x02][u8 status][u16be msgLen][utf8 msg]
///
/// Relay control frames (inside Relay ephemeral ECDH transport):
///   0x20  AgentRegister    [0x20][u16be len][json]
///   0x21  ClientConnect    [0x21][u16be len][json]
///   0x22  RelayDial        [0x22][u16be len][json]
///   0x23  AgentAttach      [0x23][u16be len][json]
///   0x24  Ping             [0x24]
///   0x25  Pong             [0x25]
///   0x26  AgentDialReject  [0x26][u16be len][json]
/// </summary>
internal static class RelayProtocol
{
    // Opt-in server to agent frame, sent only after registration succeeds.
    public const byte MsgMeshCandidates = 0x30;
    public sealed record Candidate(string Key, string Endpoint, long Expires);

    public const byte MsgOpen = 0x01;
    public const byte MsgNetworkHealth = 0x45;
    public const byte MsgProbeDirect = 0x44;
    public const byte MsgRequireDirect = 0x43;
    public const byte MsgStatus = 0x02;

    public const byte MsgAgentRegister = 0x20;
    public const byte MsgClientDatagram = 0x27;
    public const byte MsgClientConnect = 0x21;
    public const byte MsgRelayDial = 0x22;
    public const byte MsgAgentAttach = 0x23;
    public const byte MsgPing = 0x24;
    public const byte MsgPong = 0x25;
    public const byte MsgAgentDialReject = 0x26;
    public const string PairedWithKeepAlive = "paired+keepalive/1";

    public const byte StatusOk = 0;
    public const byte StatusUnauthorized = 1;
    public const byte StatusBadRequest = 2;
    public const byte StatusForbidden = 3;
    public const byte StatusConnectFailed = 4;
    public const byte StatusBusy = 5;
    public const byte StatusOffline = 6;
    public const byte StatusTimeout = 7;
    public const byte StatusError = 255;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public sealed class OpenRequest
    {
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
        public int Quic { get; set; }
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public string? UdpEndpoint { get; set; }
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public string? Candidate { get; set; }
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public string? NetworkPlan { get; set; }
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
        public bool Datagrams { get; set; }
        public string T { get; set; } = string.Empty;
    }

    public sealed class AgentRegisterRequest
    {
        public bool Mesh { get; set; }
        public string Site { get; set; } = string.Empty;
        public string Proof { get; set; } = string.Empty;
        public List<string> Targets { get; set; } = [];
        public string? Hostname { get; set; }
        public string? Version { get; set; }
    }

    public sealed class ClientConnectRequest
    {
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool NetworkKeepAlive { get; set; }
        public string User { get; set; } = string.Empty;
        public string Site { get; set; } = string.Empty;
        public string Target { get; set; } = string.Empty;
        public string Proof { get; set; } = string.Empty;
    }

    public sealed class RelayDialCommand
    {
        public string Sid { get; set; } = string.Empty;
        public string Key { get; set; } = string.Empty;
        public string Target { get; set; } = string.Empty;
        public string User { get; set; } = string.Empty;
    }

    public sealed class AgentAttachRequest
    {
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool NetworkKeepAlive { get; set; }
        public string Sid { get; set; } = string.Empty;
        public string Proof { get; set; } = string.Empty;
    }

    public sealed class AgentDialRejectNotice
    {
        public string Sid { get; set; } = string.Empty;
        public byte Status { get; set; } = StatusForbidden;
        public string Msg { get; set; } = string.Empty;
    }

    public static byte[] EncodeOpen(string target, bool quic = false, string? udpEndpoint = null, bool strict = false,
        bool probe = false, string? candidate = null, string? networkPlan = null, bool datagrams = false, bool health = false)
        => EncodeJsonFrame(health ? MsgNetworkHealth : probe ? MsgProbeDirect : strict ? MsgRequireDirect : MsgOpen,
            new OpenRequest { T = target, Quic = udpEndpoint != null ? 2 : quic ? (candidate == "ipv6" ? 3 : 1) : 0,
                UdpEndpoint = udpEndpoint, Candidate = candidate, NetworkPlan = networkPlan, Datagrams = datagrams });

    public static bool TryDecodeOpen(ReadOnlySpan<byte> data, out OpenRequest? req, out string? error)
    {
        var type = !data.IsEmpty && data[0] is MsgRequireDirect or MsgProbeDirect or MsgNetworkHealth ? data[0] : MsgOpen;
        if (!TryDecodeJsonFrame(data, type, out req, out error))
            return false;
        if (string.IsNullOrWhiteSpace(req?.T))
        {
            error = "missing target";
            return false;
        }
        return true;
    }

    public static byte[] EncodeJsonFrame<T>(byte msgType, T payload)
    {
        var json = JsonSerializer.Serialize(payload, JsonOpts);
        var jsonBytes = Encoding.UTF8.GetBytes(json);
        if (jsonBytes.Length > ushort.MaxValue)
            throw new InvalidOperationException($"Frame payload too large ({jsonBytes.Length} bytes).");

        var buf = new byte[1 + 2 + jsonBytes.Length];
        buf[0] = msgType;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), (ushort)jsonBytes.Length);
        jsonBytes.CopyTo(buf, 3);
        return buf;
    }

    public static bool TryDecodeJsonFrame<T>(
        ReadOnlySpan<byte> data,
        byte expectedType,
        out T? value,
        out string? error)
    {
        value = default;
        error = null;

        if (data.Length < 3 || data[0] != expectedType)
        {
            error = "unexpected frame type";
            return false;
        }

        var len = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(1, 2));
        if (data.Length < 3 + len)
        {
            error = "truncated frame";
            return false;
        }

        try
        {
            value = JsonSerializer.Deserialize<T>(data.Slice(3, len), JsonOpts);
            if (value is null)
            {
                error = "empty json payload";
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

    public static byte[] EncodePaired(bool keepAlive) =>
        EncodeStatus(StatusOk, keepAlive ? PairedWithKeepAlive : "paired");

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

    public static byte[] EncodePing() => [MsgPing];
    public static byte[] EncodePong() => [MsgPong];

    public static string ComputeAgentProof(string siteToken, string siteId, ReadOnlySpan<byte> transcriptHash)
    {
        var key = Encoding.UTF8.GetBytes(siteToken ?? string.Empty);
        try
        {
            var data = BuildMacInput("veil-agent-v1", transcriptHash, siteId.Trim());
            var mac = HMACSHA256.HashData(key, data);
            return Convert.ToBase64String(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool VerifyAgentProof(string siteToken, string siteId, ReadOnlySpan<byte> transcriptHash, string? proofB64)
    {
        if (string.IsNullOrEmpty(siteToken) || string.IsNullOrWhiteSpace(proofB64))
            return false;
        if (!TryDecodeBase64(proofB64, out var actual) || actual.Length != 32)
            return false;

        var key = Encoding.UTF8.GetBytes(siteToken);
        try
        {
            var data = BuildMacInput("veil-agent-v1", transcriptHash, siteId.Trim());
            var expected = HMACSHA256.HashData(key, data);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static string ComputeClientProof(
        string userToken,
        string user,
        string siteId,
        string target,
        ReadOnlySpan<byte> transcriptHash)
    {
        var key = Encoding.UTF8.GetBytes(userToken ?? string.Empty);
        try
        {
            var data = BuildMacInput("veil-client-v1", transcriptHash, user.Trim(), siteId.Trim(), target.Trim());
            var mac = HMACSHA256.HashData(key, data);
            return Convert.ToBase64String(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool VerifyClientProof(
        string userToken,
        string user,
        string siteId,
        string target,
        ReadOnlySpan<byte> transcriptHash,
        string? proofB64)
    {
        if (string.IsNullOrEmpty(userToken) || string.IsNullOrWhiteSpace(proofB64))
            return false;
        if (!TryDecodeBase64(proofB64, out var actual) || actual.Length != 32)
            return false;

        var key = Encoding.UTF8.GetBytes(userToken);
        try
        {
            var data = BuildMacInput("veil-client-v1", transcriptHash, user.Trim(), siteId.Trim(), target.Trim());
            var expected = HMACSHA256.HashData(key, data);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static string ComputeAttachProof(ReadOnlySpan<byte> attachKey, string sid, ReadOnlySpan<byte> transcriptHash)
    {
        var data = BuildMacInput("veil-attach-v1", transcriptHash, sid.Trim());
        var mac = HMACSHA256.HashData(attachKey, data);
        return Convert.ToBase64String(mac);
    }

    public static bool VerifyAttachProof(ReadOnlySpan<byte> attachKey, string sid, ReadOnlySpan<byte> transcriptHash, string? proofB64)
    {
        if (attachKey.IsEmpty || string.IsNullOrWhiteSpace(proofB64))
            return false;
        if (!TryDecodeBase64(proofB64, out var actual) || actual.Length != 32)
            return false;

        var data = BuildMacInput("veil-attach-v1", transcriptHash, sid.Trim());
        var expected = HMACSHA256.HashData(attachKey, data);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    /// <summary>
    /// Length-prefixed canonical MAC input so field boundaries can never collide.
    /// Format: [u32be len][domain] [u32be len][field0]... [u32be len][transcriptHash]
    /// </summary>
    private static byte[] BuildMacInput(string domain, ReadOnlySpan<byte> transcriptHash, params string[] fields)
    {
        var parts = new byte[fields.Length + 1][];
        parts[0] = Encoding.UTF8.GetBytes(domain);
        var total = 4 + parts[0].Length + 4 + transcriptHash.Length;
        for (var i = 0; i < fields.Length; i++)
        {
            parts[i + 1] = Encoding.UTF8.GetBytes(fields[i] ?? string.Empty);
            total += 4 + parts[i + 1].Length;
        }

        var buf = new byte[total];
        var offset = 0;
        foreach (var p in parts)
        {
            BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(offset, 4), p.Length);
            offset += 4;
            p.CopyTo(buf, offset);
            offset += p.Length;
        }

        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(offset, 4), transcriptHash.Length);
        offset += 4;
        transcriptHash.CopyTo(buf.AsSpan(offset));
        return buf;
    }

    private static bool TryDecodeBase64(string value, out byte[] bytes)
    {
        try
        {
            bytes = Convert.FromBase64String(value.Trim());
            return true;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }
}

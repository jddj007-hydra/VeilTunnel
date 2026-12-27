using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

/// <summary>
/// Application-layer E2E crypto for Veil direct tunnels and Relay transport sessions.
///
/// Handshake (cleartext, public values only):
///   C→S  [0x10][u16be spkiLen][client P-256 SPKI]
///   S→C  [0x11][u16be spkiLen][server P-256 SPKI][16 salt]
///
/// Transcript hash:
///   SHA-256(clientHello || serverHello)
///
/// Keys (HKDF-SHA256):
///   ikm  = raw ECDH shared || utf8(token)
///   okm  = HKDF(ikm, salt, info, 72)
///   c2s  = okm[0..32)    s2c = okm[32..64)
///   c2sNoncePrefix = okm[64..68)   s2cNoncePrefix = okm[68..72)
///
/// Sealed frame (both directions after handshake):
///   [12 nonce][ciphertext || 16-byte GCM tag]
///   nonce = [4-byte session prefix][8-byte be counter]
/// </summary>
internal sealed class VeilCrypto : IDisposable
{
    public const byte MsgClientHello = 0x10;
    public const byte MsgServerHello = 0x11;

    public const int SaltLen = 16;
    public const int NonceLen = 12;
    public const int TagLen = 16;
    public const int MaxSpkiLen = 120;

    public static readonly byte[] DirectHkdfInfo = "veil-v1"u8.ToArray();
    public static readonly byte[] RelayHkdfInfo = "veil-relay-v1"u8.ToArray();

    private readonly AesGcm _send;
    private readonly AesGcm _recv;
    private readonly byte[] _sendNoncePrefix = new byte[4];
    private readonly byte[] _recvNoncePrefix = new byte[4];
    private readonly byte[] _transcriptHash;
    private long _sendCounter;
    private long _recvCounter = -1;
    private bool _disposed;

    public ReadOnlySpan<byte> TranscriptHash => _transcriptHash;

    private VeilCrypto(
        byte[] sendKey,
        byte[] recvKey,
        byte[] sendNoncePrefix,
        byte[] recvNoncePrefix,
        byte[] transcriptHash)
    {
        _send = new AesGcm(sendKey, TagLen);
        _recv = new AesGcm(recvKey, TagLen);
        sendNoncePrefix.CopyTo(_sendNoncePrefix, 0);
        recvNoncePrefix.CopyTo(_recvNoncePrefix, 0);
        _transcriptHash = transcriptHash;
        CryptographicOperations.ZeroMemory(sendKey);
        CryptographicOperations.ZeroMemory(recvKey);
    }

    public static async Task<VeilCrypto> ServerHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        byte[]? hkdfInfo,
        CancellationToken ct)
    {
        var buf = new byte[4 + MaxSpkiLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3 || buf[0] != MsgClientHello)
            throw new InvalidOperationException("bad client hello");

        var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
        if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen)
            throw new InvalidOperationException("bad client hello length");

        var clientHello = buf.AsSpan(0, n).ToArray();
        var clientSpki = clientHello.AsSpan(3, spkiLen).ToArray();

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var serverSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();
        var salt = RandomNumberGenerator.GetBytes(SaltLen);

        var serverHello = new byte[3 + serverSpki.Length + SaltLen];
        serverHello[0] = MsgServerHello;
        BinaryPrimitives.WriteUInt16BigEndian(serverHello.AsSpan(1, 2), (ushort)serverSpki.Length);
        serverSpki.CopyTo(serverHello, 3);
        salt.CopyTo(serverHello, 3 + serverSpki.Length);
        await send(serverHello, ct).ConfigureAwait(false);

        var transcriptHash = ComputeTranscriptHash(clientHello, serverHello);
        var shared = DeriveShared(ecdh, clientSpki);
        return DeriveKeys(shared, salt, token, hkdfInfo ?? DirectHkdfInfo, transcriptHash, isClient: false);
    }

    public static async Task<VeilCrypto> ClientHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        byte[]? hkdfInfo,
        CancellationToken ct)
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var clientSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();

        var clientHello = new byte[3 + clientSpki.Length];
        clientHello[0] = MsgClientHello;
        BinaryPrimitives.WriteUInt16BigEndian(clientHello.AsSpan(1, 2), (ushort)clientSpki.Length);
        clientSpki.CopyTo(clientHello, 3);
        await send(clientHello, ct).ConfigureAwait(false);

        var buf = new byte[4 + MaxSpkiLen + SaltLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3 + SaltLen || buf[0] != MsgServerHello)
            throw new InvalidOperationException("bad server hello");

        var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
        if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen + SaltLen)
            throw new InvalidOperationException("bad server hello length");

        var serverHello = buf.AsSpan(0, n).ToArray();
        var serverSpki = serverHello.AsSpan(3, spkiLen).ToArray();
        var salt = serverHello.AsSpan(3 + spkiLen, SaltLen).ToArray();

        var transcriptHash = ComputeTranscriptHash(clientHello, serverHello);
        var shared = DeriveShared(ecdh, serverSpki);
        return DeriveKeys(shared, salt, token, hkdfInfo ?? DirectHkdfInfo, transcriptHash, isClient: true);
    }

    private static byte[] ComputeTranscriptHash(ReadOnlySpan<byte> clientHello, ReadOnlySpan<byte> serverHello)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(clientHello);
        sha.AppendData(serverHello);
        return sha.GetHashAndReset();
    }

    private static byte[] DeriveShared(ECDiffieHellman local, byte[] peerSpki)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerSpki, out _);
        return local.DeriveRawSecretAgreement(peer.PublicKey);
    }

    private static VeilCrypto DeriveKeys(
        byte[] shared,
        byte[] salt,
        string token,
        byte[] hkdfInfo,
        byte[] transcriptHash,
        bool isClient)
    {
        var tokenBytes = Encoding.UTF8.GetBytes(token ?? string.Empty);
        var ikm = new byte[shared.Length + tokenBytes.Length];
        shared.CopyTo(ikm, 0);
        tokenBytes.CopyTo(ikm, shared.Length);
        CryptographicOperations.ZeroMemory(shared);

        var okm = new byte[72];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, okm, salt, hkdfInfo);
        CryptographicOperations.ZeroMemory(ikm);
        CryptographicOperations.ZeroMemory(tokenBytes);

        var c2s = okm.AsSpan(0, 32).ToArray();
        var s2c = okm.AsSpan(32, 32).ToArray();
        var c2sPrefix = okm.AsSpan(64, 4).ToArray();
        var s2cPrefix = okm.AsSpan(68, 4).ToArray();
        CryptographicOperations.ZeroMemory(okm);

        return isClient
            ? new VeilCrypto(c2s, s2c, c2sPrefix, s2cPrefix, transcriptHash)
            : new VeilCrypto(s2c, c2s, s2cPrefix, c2sPrefix, transcriptHash);
    }

    /// <summary>
    /// Encrypt one frame. Note: callers that send from multiple concurrent tasks MUST hold a
    /// send lock across both <see cref="Seal"/> and the underlying socket write so frames
    /// arrive in strictly increasing counter order.
    /// </summary>
    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        var output = new byte[NonceLen + plaintext.Length + TagLen];
        SealInto(plaintext, output);
        return output;
    }

    // For a single writer which owns the buffer until the async send finishes.
    internal int SealInto(ReadOnlySpan<byte> plaintext, Span<byte> output)
    {
        if (output.Length - NonceLen - TagLen < plaintext.Length)
            throw new ArgumentException("Short seal buffer", nameof(output));
        ObjectDisposedException.ThrowIf(_disposed, this);
        var counter = Interlocked.Increment(ref _sendCounter);

        Span<byte> nonce = stackalloc byte[NonceLen];
        _sendNoncePrefix.CopyTo(nonce);
        BinaryPrimitives.WriteInt64BigEndian(nonce[4..], counter);

        nonce.CopyTo(output);
        var cipher = output.Slice(NonceLen, plaintext.Length);
        var tag = output.Slice(NonceLen + plaintext.Length, TagLen);
        _send.Encrypt(nonce, plaintext, cipher, tag);
        return NonceLen + plaintext.Length + TagLen;
    }

    public int Open(ReadOnlySpan<byte> sealedFrame, Span<byte> dst)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (sealedFrame.Length < NonceLen + TagLen)
            throw new CryptographicException("frame too short");

        var nonce = sealedFrame[..NonceLen];
        var ptLen = sealedFrame.Length - NonceLen - TagLen;
        if (dst.Length < ptLen)
            throw new ArgumentException("dst too small");

        var cipher = sealedFrame.Slice(NonceLen, ptLen);
        var tag = sealedFrame.Slice(NonceLen + ptLen, TagLen);

        var counter = BinaryPrimitives.ReadInt64BigEndian(nonce[4..]);
        if (counter <= _recvCounter)
            throw new CryptographicException("replay or reorder");
        if (!nonce[..4].SequenceEqual(_recvNoncePrefix))
            throw new CryptographicException("bad nonce prefix");

        _recv.Decrypt(nonce, cipher, tag, dst[..ptLen]);
        _recvCounter = counter;
        return ptLen;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _send.Dispose();
        _recv.Dispose();
    }
}

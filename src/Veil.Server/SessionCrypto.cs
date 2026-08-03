using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Veil.Server;

/// <summary>
/// Application-layer E2E crypto for the tunnel WebSocket.
///
/// TLS (wss) only protects the hop to the TLS terminator. A WAF/nginx that
/// holds the site certificate can still read plaintext WS frames. Encrypting
/// <em>inside</em> the WebSocket means those middleboxes only see opaque binary
/// — including on plain ws:// :80.
///
/// Handshake (cleartext, public values only):
///   C→S  [0x10][u16be spkiLen][client P-256 SPKI]
///   S→C  [0x11][u16be spkiLen][server P-256 SPKI][16 salt]
///
/// Keys (HKDF-SHA256):
///   ikm  = raw ECDH shared || utf8(token)
///   okm  = HKDF(ikm, salt, info="veil-v1", 72)
///   c2s  = okm[0..32)    s2c = okm[32..64)
///   c2sNoncePrefix = okm[64..68)   s2cNoncePrefix = okm[68..72)
///
/// Sealed frame (both directions after handshake):
///   [12 nonce][ciphertext || 16-byte GCM tag]
///   nonce = [4-byte session prefix][8-byte be counter]
/// </summary>
internal sealed class SessionCrypto : IDisposable
{
    public const byte MsgClientHello = 0x10;
    public const byte MsgServerHello = 0x11;

    public const int SaltLen = 16;
    public const int NonceLen = 12;
    public const int TagLen = 16;
    public const int MaxSpkiLen = 120;

    private static readonly byte[] HkdfInfo = "veil-v1"u8.ToArray();

    private readonly AesGcm _send;
    private readonly AesGcm _recv;
    private readonly byte[] _sendNoncePrefix = new byte[4];
    private readonly byte[] _recvNoncePrefix = new byte[4];
    private long _sendCounter;
    private long _recvCounter = -1;
    private readonly byte[] _nonceBuf = new byte[NonceLen];
    private bool _disposed;

    private SessionCrypto(byte[] sendKey, byte[] recvKey, byte[] sendNoncePrefix, byte[] recvNoncePrefix)
    {
        _send = new AesGcm(sendKey, TagLen);
        _recv = new AesGcm(recvKey, TagLen);
        sendNoncePrefix.CopyTo(_sendNoncePrefix, 0);
        recvNoncePrefix.CopyTo(_recvNoncePrefix, 0);
        CryptographicOperations.ZeroMemory(sendKey);
        CryptographicOperations.ZeroMemory(recvKey);
    }

    public static async Task<SessionCrypto> ServerHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        CancellationToken ct)
    {
        var buf = new byte[4 + MaxSpkiLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3 || buf[0] != MsgClientHello)
            throw new InvalidOperationException("bad client hello");

        var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
        if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen)
            throw new InvalidOperationException("bad client hello length");

        var clientSpki = buf.AsSpan(3, spkiLen).ToArray();

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var serverSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();
        var salt = RandomNumberGenerator.GetBytes(SaltLen);

        var hello = new byte[3 + serverSpki.Length + SaltLen];
        hello[0] = MsgServerHello;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)serverSpki.Length);
        serverSpki.CopyTo(hello, 3);
        salt.CopyTo(hello, 3 + serverSpki.Length);
        await send(hello, ct).ConfigureAwait(false);

        var shared = DeriveShared(ecdh, clientSpki);
        return DeriveKeys(shared, salt, token, isClient: false);
    }

    public static async Task<SessionCrypto> ClientHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        CancellationToken ct)
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var clientSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();

        var hello = new byte[3 + clientSpki.Length];
        hello[0] = MsgClientHello;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)clientSpki.Length);
        clientSpki.CopyTo(hello, 3);
        await send(hello, ct).ConfigureAwait(false);

        var buf = new byte[4 + MaxSpkiLen + SaltLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3 + SaltLen || buf[0] != MsgServerHello)
            throw new InvalidOperationException("bad server hello");

        var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
        if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen + SaltLen)
            throw new InvalidOperationException("bad server hello length");

        var serverSpki = buf.AsSpan(3, spkiLen).ToArray();
        var salt = buf.AsSpan(3 + spkiLen, SaltLen).ToArray();

        var shared = DeriveShared(ecdh, serverSpki);
        return DeriveKeys(shared, salt, token, isClient: true);
    }

    private static byte[] DeriveShared(ECDiffieHellman local, byte[] peerSpki)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerSpki, out _);
        // Raw shared secret (no extra hash) — HKDF is applied next.
        return local.DeriveRawSecretAgreement(peer.PublicKey);
    }

    private static SessionCrypto DeriveKeys(byte[] shared, byte[] salt, string token, bool isClient)
    {
        var tokenBytes = System.Text.Encoding.UTF8.GetBytes(token ?? string.Empty);
        var ikm = new byte[shared.Length + tokenBytes.Length];
        shared.CopyTo(ikm, 0);
        tokenBytes.CopyTo(ikm, shared.Length);
        CryptographicOperations.ZeroMemory(shared);

        // 32 c2s + 32 s2c + 4 + 4 nonce prefixes
        var okm = new byte[72];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, okm, salt, HkdfInfo);
        CryptographicOperations.ZeroMemory(ikm);
        CryptographicOperations.ZeroMemory(tokenBytes);

        var c2s = okm.AsSpan(0, 32).ToArray();
        var s2c = okm.AsSpan(32, 32).ToArray();
        var c2sPrefix = okm.AsSpan(64, 4).ToArray();
        var s2cPrefix = okm.AsSpan(68, 4).ToArray();
        CryptographicOperations.ZeroMemory(okm);

        return isClient
            ? new SessionCrypto(c2s, s2c, c2sPrefix, s2cPrefix)
            : new SessionCrypto(s2c, c2s, s2cPrefix, c2sPrefix);
    }

    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var counter = Interlocked.Increment(ref _sendCounter);
        _sendNoncePrefix.CopyTo(_nonceBuf, 0);
        BinaryPrimitives.WriteInt64BigEndian(_nonceBuf.AsSpan(4), counter);

        var output = new byte[NonceLen + plaintext.Length + TagLen];
        _nonceBuf.CopyTo(output, 0);
        var cipher = output.AsSpan(NonceLen, plaintext.Length);
        var tag = output.AsSpan(NonceLen + plaintext.Length, TagLen);
        _send.Encrypt(_nonceBuf, plaintext, cipher, tag);
        return output;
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

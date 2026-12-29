using System.Buffers;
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
/// v1 Handshake (default when PaddingMode.None):
///   C→S  [0x10][u16be spkiLen][client P-256 SPKI]
///   S→C  [0x11][u16be spkiLen][server P-256 SPKI][16 salt]
///
/// v2 Handshake (opt-in padding negotiation, backward compatible on servers):
///   C→S  [0x12][u16be spkiLen][client P-256 SPKI][u8 mode][u16be padLen][random pad]
///   S→C  [0x13][u16be spkiLen][server P-256 SPKI][16 salt][u8 activeMode][u16be padLen][random pad]
///
/// Transcript hash:
///   SHA-256(rawClientHello || rawServerHello)
///
/// Keys (HKDF-SHA256):
///   ikm  = raw ECDH shared || utf8(token)
///   okm  = HKDF(ikm, salt, info, 72)
///   c2s  = okm[0..32)    s2c = okm[32..64)
///   c2sNoncePrefix = okm[64..68)   s2cNoncePrefix = okm[68..72)
///
/// Sealed frame:
///   v1: [12 nonce][ciphertext(plaintext) || 16-byte GCM tag]
///   v2: [12 nonce][ciphertext(u16be plainLen || plaintext || random pad) || 16-byte GCM tag]
/// </summary>
internal sealed class VeilCrypto : IDisposable
{
    public const byte MsgClientHello = 0x10;
    public const byte MsgServerHello = 0x11;
    public const byte MsgClientHelloV2 = 0x12;
    public const byte MsgServerHelloV2 = 0x13;

    public const int SaltLen = 16;
    public const int NonceLen = 12;
    public const int TagLen = 16;
    public const int MaxSpkiLen = 120;
    public const int MinHandshakePadLen = 16;
    public const int MaxHandshakePadLen = 192;
    public const int MaxFramePadLen = 512;
    public const int MaxFrameOverhead = NonceLen + TagLen + 2 + MaxFramePadLen;

    public static readonly byte[] DirectHkdfInfo = "veil-v1"u8.ToArray();
    public static readonly byte[] RelayHkdfInfo = "veil-relay-v1"u8.ToArray();

    private static readonly int[] Buckets = [64, 128, 256, 512, 1024, 1408];

    private readonly AesGcm _send;
    private readonly AesGcm _recv;
    private readonly byte[] _sendNoncePrefix = new byte[4];
    private readonly byte[] _recvNoncePrefix = new byte[4];
    private readonly byte[] _transcriptHash;
    private readonly PaddingMode _paddingMode;
    private readonly bool _paddedFraming;
    private long _sendCounter;
    private long _recvCounter = -1;
    private bool _disposed;

    public ReadOnlySpan<byte> TranscriptHash => _transcriptHash;
    public PaddingMode ActivePaddingMode => _paddingMode;
    public bool IsPaddedV2 => _paddedFraming;

    private VeilCrypto(
        byte[] sendKey,
        byte[] recvKey,
        byte[] sendNoncePrefix,
        byte[] recvNoncePrefix,
        byte[] transcriptHash,
        PaddingMode paddingMode,
        bool paddedFraming)
    {
        _send = new AesGcm(sendKey, TagLen);
        _recv = new AesGcm(recvKey, TagLen);
        sendNoncePrefix.CopyTo(_sendNoncePrefix, 0);
        recvNoncePrefix.CopyTo(_recvNoncePrefix, 0);
        _transcriptHash = transcriptHash;
        _paddingMode = paddingMode;
        _paddedFraming = paddedFraming;
        CryptographicOperations.ZeroMemory(sendKey);
        CryptographicOperations.ZeroMemory(recvKey);
    }

    public static async Task<VeilCrypto> ServerHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        byte[]? hkdfInfo,
        CancellationToken ct,
        PaddingMode preferredPadding = PaddingMode.None)
    {
        var buf = new byte[4 + MaxSpkiLen + 3 + MaxHandshakePadLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3)
            throw new InvalidOperationException("bad client hello");

        bool isV2;
        byte[] clientHello;
        byte[] clientSpki;
        PaddingMode activeMode = PaddingMode.None;

        if (buf[0] == MsgClientHello)
        {
            isV2 = false;
            var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
            if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen)
                throw new InvalidOperationException("bad client hello length");
            clientHello = buf.AsSpan(0, n).ToArray();
            clientSpki = clientHello.AsSpan(3, spkiLen).ToArray();
        }
        else if (buf[0] == MsgClientHelloV2)
        {
            isV2 = true;
            var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
            if (spkiLen == 0 || spkiLen > MaxSpkiLen || n < 3 + spkiLen + 3)
                throw new InvalidOperationException("bad client hello v2 length");

            var modeByte = buf[3 + spkiLen];
            if (modeByte > (byte)PaddingMode.Bucket)
                throw new InvalidOperationException("unsupported padding mode");

            var padLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(3 + spkiLen + 1, 2));
            if (padLen > MaxHandshakePadLen || n != 3 + spkiLen + 3 + padLen)
                throw new InvalidOperationException("bad client hello v2 padding length");

            var clientMode = (PaddingMode)modeByte;
            activeMode = clientMode != PaddingMode.None ? clientMode : preferredPadding;
            clientHello = buf.AsSpan(0, n).ToArray();
            clientSpki = clientHello.AsSpan(3, spkiLen).ToArray();
        }
        else
        {
            throw new InvalidOperationException("bad client hello");
        }

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var serverSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();
        var salt = RandomNumberGenerator.GetBytes(SaltLen);

        byte[] serverHello = isV2
            ? BuildServerHelloV2(serverSpki, salt, activeMode)
            : BuildServerHelloV1(serverSpki, salt);

        await send(serverHello, ct).ConfigureAwait(false);

        var transcriptHash = ComputeTranscriptHash(clientHello, serverHello);
        var shared = DeriveShared(ecdh, clientSpki);
        return DeriveKeys(shared, salt, token, hkdfInfo ?? DirectHkdfInfo, transcriptHash,
            isClient: false, activeMode, isV2);
    }

    public static async Task<VeilCrypto> ClientHandshakeAsync(
        Func<byte[], CancellationToken, Task<int>> receiveFull,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> send,
        string token,
        byte[]? hkdfInfo,
        CancellationToken ct,
        PaddingMode paddingMode = PaddingMode.None)
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var clientSpki = ecdh.PublicKey.ExportSubjectPublicKeyInfo();
        bool useV2 = paddingMode != PaddingMode.None;

        byte[] clientHello = useV2
            ? BuildClientHelloV2(clientSpki, paddingMode)
            : BuildClientHelloV1(clientSpki);

        await send(clientHello, ct).ConfigureAwait(false);

        var buf = new byte[4 + MaxSpkiLen + SaltLen + 3 + MaxHandshakePadLen];
        var n = await receiveFull(buf, ct).ConfigureAwait(false);
        if (n < 3 + SaltLen)
            throw new InvalidOperationException("bad server hello");

        byte[] serverHello;
        byte[] serverSpki;
        byte[] salt;
        PaddingMode activeMode = PaddingMode.None;
        bool paddedFraming = false;

        if (!useV2)
        {
            if (buf[0] != MsgServerHello)
                throw new InvalidOperationException("bad server hello");
            var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
            if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen + SaltLen)
                throw new InvalidOperationException("bad server hello length");

            serverHello = buf.AsSpan(0, n).ToArray();
            serverSpki = serverHello.AsSpan(3, spkiLen).ToArray();
            salt = serverHello.AsSpan(3 + spkiLen, SaltLen).ToArray();
        }
        else if (buf[0] == MsgServerHello)
        {
            // Peer server is v1-only: transparently downgrade framing to v1 (same crypto).
            var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
            if (spkiLen == 0 || spkiLen > MaxSpkiLen || n != 3 + spkiLen + SaltLen)
                throw new InvalidOperationException("bad server hello length");

            serverHello = buf.AsSpan(0, n).ToArray();
            serverSpki = serverHello.AsSpan(3, spkiLen).ToArray();
            salt = serverHello.AsSpan(3 + spkiLen, SaltLen).ToArray();
        }
        else if (buf[0] == MsgServerHelloV2)
        {
            var spkiLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(1, 2));
            if (spkiLen == 0 || spkiLen > MaxSpkiLen || n < 3 + spkiLen + SaltLen + 3)
                throw new InvalidOperationException("bad server hello v2 length");

            var extOffset = 3 + spkiLen + SaltLen;
            var modeByte = buf[extOffset];
            if (modeByte > (byte)PaddingMode.Bucket)
                throw new InvalidOperationException("unsupported server padding mode");

            var padLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(extOffset + 1, 2));
            if (padLen > MaxHandshakePadLen || n != extOffset + 3 + padLen)
                throw new InvalidOperationException("bad server hello v2 padding length");

            activeMode = (PaddingMode)modeByte;
            paddedFraming = true;
            serverHello = buf.AsSpan(0, n).ToArray();
            serverSpki = serverHello.AsSpan(3, spkiLen).ToArray();
            salt = serverHello.AsSpan(3 + spkiLen, SaltLen).ToArray();
        }
        else
        {
            throw new InvalidOperationException("bad server hello");
        }

        var transcriptHash = ComputeTranscriptHash(clientHello, serverHello);
        var shared = DeriveShared(ecdh, serverSpki);
        return DeriveKeys(shared, salt, token, hkdfInfo ?? DirectHkdfInfo, transcriptHash,
            isClient: true, activeMode, paddedFraming);
    }

    private static byte[] BuildClientHelloV1(byte[] spki)
    {
        var hello = new byte[3 + spki.Length];
        hello[0] = MsgClientHello;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)spki.Length);
        spki.CopyTo(hello, 3);
        return hello;
    }

    private static byte[] BuildClientHelloV2(byte[] spki, PaddingMode mode)
    {
        var padLen = RandomNumberGenerator.GetInt32(MinHandshakePadLen, MaxHandshakePadLen + 1);
        var hello = new byte[3 + spki.Length + 3 + padLen];
        hello[0] = MsgClientHelloV2;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)spki.Length);
        spki.CopyTo(hello, 3);
        var ext = hello.AsSpan(3 + spki.Length);
        ext[0] = (byte)mode;
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(1, 2), (ushort)padLen);
        RandomNumberGenerator.Fill(ext.Slice(3, padLen));
        return hello;
    }

    private static byte[] BuildServerHelloV1(byte[] spki, byte[] salt)
    {
        var hello = new byte[3 + spki.Length + SaltLen];
        hello[0] = MsgServerHello;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)spki.Length);
        spki.CopyTo(hello, 3);
        salt.CopyTo(hello, 3 + spki.Length);
        return hello;
    }

    private static byte[] BuildServerHelloV2(byte[] spki, byte[] salt, PaddingMode activeMode)
    {
        var padLen = RandomNumberGenerator.GetInt32(MinHandshakePadLen, MaxHandshakePadLen + 1);
        var hello = new byte[3 + spki.Length + SaltLen + 3 + padLen];
        hello[0] = MsgServerHelloV2;
        BinaryPrimitives.WriteUInt16BigEndian(hello.AsSpan(1, 2), (ushort)spki.Length);
        spki.CopyTo(hello, 3);
        salt.CopyTo(hello, 3 + spki.Length);
        var ext = hello.AsSpan(3 + spki.Length + SaltLen);
        ext[0] = (byte)activeMode;
        BinaryPrimitives.WriteUInt16BigEndian(ext.Slice(1, 2), (ushort)padLen);
        RandomNumberGenerator.Fill(ext.Slice(3, padLen));
        return hello;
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
        bool isClient,
        PaddingMode paddingMode,
        bool paddedFraming)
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
            ? new VeilCrypto(c2s, s2c, c2sPrefix, s2cPrefix, transcriptHash, paddingMode, paddedFraming)
            : new VeilCrypto(s2c, c2s, s2cPrefix, c2sPrefix, transcriptHash, paddingMode, paddedFraming);
    }

    private int ComputePadLength(int plainLen)
    {
        if (!_paddedFraming || _paddingMode == PaddingMode.None)
            return 0;

        if (_paddingMode == PaddingMode.Random)
            return plainLen < 256
                ? RandomNumberGenerator.GetInt32(16, 161)
                : RandomNumberGenerator.GetInt32(0, 65);

        // Bucket mode: align (2 + plainLen) up to standard buckets, else 256-byte boundary.
        var total = 2 + plainLen;
        foreach (var bucket in Buckets)
        {
            if (total <= bucket)
                return bucket - total;
        }

        var rem = total % 256;
        return rem == 0 ? 0 : 256 - rem;
    }

    /// <summary>
    /// Encrypt one frame. Note: callers that send from multiple concurrent tasks MUST hold a
    /// send lock across both <see cref="Seal"/> and the underlying socket write so frames
    /// arrive in strictly increasing counter order.
    /// </summary>
    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        if (_paddedFraming)
        {
            if (plaintext.Length > ushort.MaxValue)
                throw new ArgumentException("Plaintext exceeds v2 frame limit (65535 bytes).", nameof(plaintext));
            var padLen = ComputePadLength(plaintext.Length);
            var innerLen = 2 + plaintext.Length + padLen;
            var output = new byte[NonceLen + innerLen + TagLen];
            SealInto(plaintext, output, padLen);
            return output;
        }

        var v1 = new byte[NonceLen + plaintext.Length + TagLen];
        SealInto(plaintext, v1, 0);
        return v1;
    }

    // For a single writer which owns the buffer until the async send finishes.
    internal int SealInto(ReadOnlySpan<byte> plaintext, Span<byte> output)
    {
        var padLen = ComputePadLength(plaintext.Length);
        return SealInto(plaintext, output, padLen);
    }

    private int SealInto(ReadOnlySpan<byte> plaintext, Span<byte> output, int padLen)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!_paddedFraming)
        {
            if (output.Length - NonceLen - TagLen < plaintext.Length)
                throw new ArgumentException("Short seal buffer", nameof(output));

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

        if (plaintext.Length > ushort.MaxValue)
            throw new ArgumentException("Plaintext exceeds v2 frame limit (65535 bytes).", nameof(plaintext));

        var innerLen = 2 + plaintext.Length + padLen;
        if (output.Length - NonceLen - TagLen < innerLen)
            throw new ArgumentException("Short seal buffer", nameof(output));

        var rented = ArrayPool<byte>.Shared.Rent(innerLen);
        try
        {
            var inner = rented.AsSpan(0, innerLen);
            BinaryPrimitives.WriteUInt16BigEndian(inner, (ushort)plaintext.Length);
            plaintext.CopyTo(inner.Slice(2, plaintext.Length));
            if (padLen > 0)
                RandomNumberGenerator.Fill(inner.Slice(2 + plaintext.Length, padLen));

            var counter = Interlocked.Increment(ref _sendCounter);
            Span<byte> nonce = stackalloc byte[NonceLen];
            _sendNoncePrefix.CopyTo(nonce);
            BinaryPrimitives.WriteInt64BigEndian(nonce[4..], counter);

            nonce.CopyTo(output);
            var cipher = output.Slice(NonceLen, innerLen);
            var tag = output.Slice(NonceLen + innerLen, TagLen);
            _send.Encrypt(nonce, inner, cipher, tag);
            return NonceLen + innerLen + TagLen;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented.AsSpan(0, innerLen));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public int Open(ReadOnlySpan<byte> sealedFrame, Span<byte> dst)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (sealedFrame.Length < NonceLen + TagLen)
            throw new CryptographicException("frame too short");

        var nonce = sealedFrame[..NonceLen];
        var innerLen = sealedFrame.Length - NonceLen - TagLen;
        var cipher = sealedFrame.Slice(NonceLen, innerLen);
        var tag = sealedFrame.Slice(NonceLen + innerLen, TagLen);

        var counter = BinaryPrimitives.ReadInt64BigEndian(nonce[4..]);
        if (counter <= _recvCounter)
            throw new CryptographicException("replay or reorder");
        if (!nonce[..4].SequenceEqual(_recvNoncePrefix))
            throw new CryptographicException("bad nonce prefix");

        if (!_paddedFraming)
        {
            if (dst.Length < innerLen)
                throw new ArgumentException("dst too small");
            _recv.Decrypt(nonce, cipher, tag, dst[..innerLen]);
            _recvCounter = counter;
            return innerLen;
        }

        if (innerLen < 2)
            throw new CryptographicException("v2 frame too short");

        var rented = ArrayPool<byte>.Shared.Rent(innerLen);
        try
        {
            var inner = rented.AsSpan(0, innerLen);
            _recv.Decrypt(nonce, cipher, tag, inner);
            var realLen = BinaryPrimitives.ReadUInt16BigEndian(inner);
            if (2 + realLen > innerLen)
                throw new CryptographicException("invalid v2 frame length");
            if (dst.Length < realLen)
                throw new ArgumentException("dst too small");
            inner.Slice(2, realLen).CopyTo(dst);
            _recvCounter = counter;
            return realLen;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented.AsSpan(0, innerLen));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _send.Dispose();
        _recv.Dispose();
    }
}

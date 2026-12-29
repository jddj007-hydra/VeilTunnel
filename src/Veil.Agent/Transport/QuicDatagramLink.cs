using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// Only used by the IP pump. The helper terminates a pinned, ticket-authenticated
// QUIC connection. No reusable key or ticket appears on the command line.
internal sealed class QuicDatagramLink : IQuicPacketLink
{
    private static readonly string ProgramPath = Path.Combine(AppContext.BaseDirectory,
        OperatingSystem.IsWindows() ? "veil-dgram.exe" : "veil-dgram");
    internal static bool Available => InterfaceCommand.Executable(ProgramPath);
    private readonly Process _child;
    private readonly Stream _input, _output;
    private readonly byte[] _read = new byte[2];
    private readonly DatagramBatch _outgoing;
    private int _disposed;
    public bool IsOpen => _disposed == 0 && !_child.HasExited;
    public string? CloseStatusDescription => null;
    public LinkClose? CloseStatus => null;

    internal QuicDatagramLink(bool server, IPEndPoint endpoint)
    {
        var start = new ProcessStartInfo(ProgramPath)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true,
            ArgumentList = { server ? "listen" : "dial", endpoint.ToString() }
        };
        _child = Process.Start(start) ?? throw new IOException("Cannot start veil-dgram");
        _input = _child.StandardInput.BaseStream;
        _outgoing = new DatagramBatch(_input);
        // Read the length and payload together when the pipe has both.
        _output = new BufferedStream(_child.StandardOutput.BaseStream, 16 * 1024);
    }

    internal async Task<(int Port, byte[] Pin)> ListenAsync(byte[] ticket, CancellationToken ct)
    {
        using var interrupt = ct.Register(Abort);
        await _input.WriteAsync(ticket, ct);
        var reply = new byte[34];
        await _output.ReadExactlyAsync(reply, ct);
        return (BinaryPrimitives.ReadUInt16BigEndian(reply), reply[2..]);
    }

    internal async Task ConfirmAsync(byte[]? ticket, byte[]? pin, CancellationToken ct)
    {
        using var interrupt = ct.Register(Abort);
        if (ticket != null)
        {
            await _input.WriteAsync(ticket, ct);
            await _input.WriteAsync(pin!, ct);
        }
        var ack = new byte[1];
        await _output.ReadExactlyAsync(ack, ct);
        if (ack[0] != 1) throw new IOException("DATAGRAM was not confirmed");
    }

    // This batches only the pipe write. Each IP packet has its own length
    // and is passed to QUIC as a separate, unordered datagram.
    internal sealed class DatagramBatch(Stream pipe) : IDisposable
    {
        private readonly byte[] _write = new byte[4096];
        private int _size;
        private int Available => _write.Length - _size - 2;

        internal int Append(ReadOnlySpan<byte> packet)
        {
            if (packet.Length is < 20 or > 1150 || packet.Length > Available)
                throw new IOException("Invalid IP size");
            BinaryPrimitives.WriteUInt16BigEndian(_write.AsSpan(_size), (ushort)packet.Length);
            packet.CopyTo(_write.AsSpan(_size + 2));
            _size += packet.Length + 2;
            return Available;
        }

        internal ValueTask SendAsync(CancellationToken ct)
        {
            var bytes = _write.AsMemory(0, _size);
            _size = 0;
            return pipe.WriteAsync(bytes, ct);
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_write);
    }

    int IQuicPacketLink.AppendPacket(ReadOnlySpan<byte> packet) => _outgoing.Append(packet);
    ValueTask IQuicPacketLink.SendPacketsAsync(CancellationToken ct) => _outgoing.SendAsync(ct);

    public ValueTask SendAsync(ReadOnlyMemory<byte> bytes, bool endOfMessage, CancellationToken ct)
    {
        if (!endOfMessage) throw new IOException("Invalid IP size");
        _outgoing.Append(bytes.Span);
        return _outgoing.SendAsync(ct);
    }

    public async ValueTask<FramePart> ReceiveAsync(Memory<byte> buffer, CancellationToken ct)
    {
        await _output.ReadExactlyAsync(_read, ct);
        int n = BinaryPrimitives.ReadUInt16BigEndian(_read);
        if (n is < 20 or > 1150 || n > buffer.Length) throw new IOException("Oversized IP packet");
        await _output.ReadExactlyAsync(buffer[..n], ct);
        return new FramePart(n, true);
    }

    public Task CloseAsync(LinkClose status, string reason, CancellationToken ct) => DisposeAsync().AsTask();

    public void Abort()
    {
        try { if (!_child.HasExited) _child.Kill(); }
        catch (InvalidOperationException) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Abort();
        try { await _child.WaitForExitAsync(); }
        finally { _outgoing.Dispose(); _input.Dispose(); _output.Dispose(); _child.Dispose(); }
    }
}

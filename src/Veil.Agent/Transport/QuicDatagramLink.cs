using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#else
namespace Veil.Core;
#endif

// Only used by the IP pump. The helper terminates a pinned, ticket-authenticated
// QUIC connection. No reusable key or ticket appears on the command line.
internal sealed class QuicDatagramLink : IFrameLink
{
    private static readonly string ProgramPath = Path.Combine(AppContext.BaseDirectory,
        OperatingSystem.IsWindows() ? "veil-dgram.exe" : "veil-dgram");
    internal static bool Available => InterfaceCommand.Executable(ProgramPath);
    private readonly Process _child;
    private readonly Stream _input, _output;
    private readonly byte[] _read = new byte[2], _write = new byte[1152];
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
        _output = _child.StandardOutput.BaseStream;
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

    public async ValueTask SendAsync(ReadOnlyMemory<byte> bytes, bool endOfMessage, CancellationToken ct)
    {
        if (!endOfMessage || bytes.Length is < 20 or > 1150) throw new IOException("Invalid IP size");
        BinaryPrimitives.WriteUInt16BigEndian(_write, (ushort)bytes.Length);
        bytes.CopyTo(_write.AsMemory(2));
        await _input.WriteAsync(_write.AsMemory(0, bytes.Length + 2), ct);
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
        finally { _input.Dispose(); _output.Dispose(); _child.Dispose(); }
    }
}

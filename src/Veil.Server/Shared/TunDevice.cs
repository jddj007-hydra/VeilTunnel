using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

// One dedicated reader, one writer. Join both before disposing the handle.
internal interface IPacketDevice : IDisposable
{
    void DiscardPending() => throw new NotSupportedException();
    int Read(byte[] buffer, CancellationToken stop);
    bool Write(byte[] packet, int length);
}

internal static class InterfaceCommand
{
    private const int ExecutePermission = 1; // X_OK
    [DllImport("libc", EntryPoint = "access")]
    private static extern int Access(string path, int mode);

    internal static bool Executable(string path) =>
        File.Exists(path) && (!OperatingSystem.IsLinux() || Access(path, ExecutePermission) == 0);

    internal static string? IpTool =>
        new[] { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" }.FirstOrDefault(Executable);

    internal static async Task Execute(string program, CancellationToken stop, params string[] args)
    {
        var start = new ProcessStartInfo(program) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var p = Process.Start(start) ?? throw new IOException("Cannot configure interface");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        var error = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEndAsync();
        try { await p.WaitForExitAsync(timeout.Token); }
        catch
        {
            if (!p.HasExited) p.Kill();
            await p.WaitForExitAsync();
            throw;
        }
        if (p.ExitCode != 0) throw new IOException($"{program} failed: {await error} {await output}");
    }

    internal static void CheckName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 15 || !char.IsAsciiLetter(name[0]) ||
            name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')))
            throw new ArgumentException("Invalid VeilNet interface name");
    }
}

internal sealed class LinuxTun : IPacketDevice
{
    [DllImport("libc", SetLastError = true)] private static extern int open(string file, int flags);
    [DllImport("libc", SetLastError = true)] private static extern int ioctl(int fd, nuint request, byte[] arg);
    [DllImport("libc", SetLastError = true)] private static extern nint read(int fd, [Out] byte[] packet, nuint size);
    [DllImport("libc", SetLastError = true)] private static extern nint write(int fd, byte[] packet, nuint size);
    [DllImport("libc", SetLastError = true)] private static extern int poll(ref PollFd fds, nuint count, int timeout);
    [DllImport("libc")] private static extern int close(int fd);
    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd { public int Fd; public short Events; public short Returned; }

    private int _fd;
    internal LinuxTun(string name)
    {
        InterfaceCommand.CheckName(name);
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
            throw new PlatformNotSupportedException("Linux x64 or arm64 required");
        _fd = open("/dev/net/tun", 2 | 0x800 | 0x80000); // RDWR, NONBLOCK, CLOEXEC
        if (_fd < 0) throw new Win32Exception(Marshal.GetLastPInvokeError(), "Cannot open /dev/net/tun");
        var ifreq = new byte[40];
        Encoding.ASCII.GetBytes(name).CopyTo(ifreq, 0);
        BitConverter.GetBytes((ushort)0x9001).CopyTo(ifreq, 16); // TUN | NO_PI | TUN_EXCL
        if (ioctl(_fd, 0x400454ca, ifreq) < 0)
        {
            var error = Marshal.GetLastPInvokeError();
            Dispose();
            throw new Win32Exception(error, $"TUNSETIFF failed on {name}");
        }
    }

    public int Read(byte[] buffer, CancellationToken stop)
    {
        var fd = new PollFd { Fd = _fd, Events = 1 };
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            // Drain bursts directly. The descriptor is nonblocking, so only
            // an empty TUN queue needs a cancellable readiness wait.
            int n = (int)read(_fd, buffer, (nuint)buffer.Length);
            if (n > 0) return n;
            if (n == 0) throw new EndOfStreamException();
            int error = Marshal.GetLastPInvokeError();
            if (error == 4) continue;
            if (error != 11) throw new Win32Exception(error);
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                int ready = poll(ref fd, 1, 100);
                if (ready > 0)
                {
                    if ((fd.Returned & 1) == 0) throw new IOException("TUN disconnected");
                    break;
                }
                if (ready == 0) continue;
                error = Marshal.GetLastPInvokeError();
                if (error is not (4 or 11)) throw new Win32Exception(error);
            }
        }
    }

    public void DiscardPending()
    {
        // The fd was opened O_NONBLOCK. Never replay packets from a gap
        // between authorizations. Bound work under continuous traffic.
        var buffer = new byte[1151];
        for (int i = 0; i < 4096; i++)
        {
            var n = read(_fd, buffer, (nuint)buffer.Length);
            if (n > 0) continue;
            if (n < 0 && Marshal.GetLastPInvokeError() == 11) return;
            throw new IOException("Cannot drain TUN");
        }
        throw new IOException("TUN queue did not drain");
    }

    public bool Write(byte[] packet, int length)
    {
        if ((uint)length > packet.Length) throw new ArgumentOutOfRangeException(nameof(length));
        if (write(_fd, packet, (nuint)length) == length) return true;
        int error = Marshal.GetLastPInvokeError();
        if (error is 4 or 11 or 105) return false;
        throw new Win32Exception(error);
    }

    // A non-persistent TUN and its device routes disappear on last close, even on SIGKILL.
    public void Dispose()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0) close(fd);
    }
}

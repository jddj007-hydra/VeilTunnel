using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

#if VEIL_CLIENT_CORE
namespace Veil.Client.Core;
#elif VEIL_SERVER_CORE
namespace Veil.Server.Core;
#else
namespace Veil.Core;
#endif

internal sealed class WindowsTun : IPacketDevice
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate nint Create(string name, string type, nint guid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint Start(nint adapter, uint capacity);
    private delegate void Close(nint handle);
    private delegate void Luid(nint adapter, out ulong luid);
    private delegate nint WaitEvent(nint session);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    private delegate nint Receive(nint session, out uint length);
    private delegate void Release(nint session, nint packet);

    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(nint handle, uint timeout);
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

    private nint _dll, _adapter, _session, _event;
    private readonly Close _close, _end;
    private readonly Receive _receive;
    private readonly Start _allocate;
    private readonly Release _release, _send;
    internal uint Index { get; }

    internal WindowsTun(string name)
    {
        InterfaceCommand.CheckName(name);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            throw new IOException($"Interface {name} already exists");

        // Never search the current working directory or PATH for a privileged DLL.
        _dll = NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"));
        T Export<T>(string symbol) where T : Delegate =>
            Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(_dll, "Wintun" + symbol));
        try
        {
            _close = Export<Close>("CloseAdapter");
            _end = Export<Close>("EndSession");
            _receive = Export<Receive>("ReceivePacket");
            _allocate = Export<Start>("AllocateSendPacket");
            _release = Export<Release>("ReleaseReceivePacket");
            _send = Export<Release>("SendPacket");
            _adapter = Export<Create>("CreateAdapter")(name, "VeilNet", 0);
            if (_adapter == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            Export<Luid>("GetAdapterLUID")(_adapter, out var luid);
            var rc = ConvertInterfaceLuidToIndex(ref luid, out var index);
            if (rc != 0) throw new Win32Exception((int)rc);
            Index = index;
            _session = Export<Start>("StartSession")(_adapter, 4 * 1024 * 1024);
            if (_session == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            _event = Export<WaitEvent>("GetReadWaitEvent")(_session);
            if (_event == 0) throw new IOException("Missing Wintun read event");
        }
        catch { Dispose(); throw; }
    }

    public int Read(byte[] buffer, CancellationToken stop)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            var packet = _receive(_session, out var length);
            if (packet == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error != 259) throw new Win32Exception(error);
                if (WaitForSingleObject(_event, 100) is not (0 or 258))
                    throw new IOException("Wintun wait failed");
                continue;
            }
            try
            {
                if (length > buffer.Length) continue;
                Marshal.Copy(packet, buffer, 0, (int)length);
                return (int)length;
            }
            finally { _release(_session, packet); }
        }
    }

    public void DiscardPending()
    {
        for (int i = 0; i < 4096; i++)
        {
            var packet = _receive(_session, out _);
            if (packet != 0) { _release(_session, packet); continue; }
            if (Marshal.GetLastPInvokeError() == 259) return;
            throw new IOException("Cannot drain Wintun");
        }
        throw new IOException("Wintun queue did not drain");
    }

    public bool Write(byte[] packet, int length)
    {
        if ((uint)length > packet.Length) throw new ArgumentOutOfRangeException(nameof(length));
        var memory = _allocate(_session, (uint)length);
        if (memory == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == 111) return false;
            throw new Win32Exception(error);
        }
        Marshal.Copy(packet, 0, memory, length);
        _send(_session, memory);
        return true;
    }

    public void Dispose()
    {
        if (_session != 0) { _end(_session); _session = 0; }
        if (_adapter != 0) { _close(_adapter); _adapter = 0; }
        if (_dll != 0) { NativeLibrary.Free(_dll); _dll = 0; }
    }
}

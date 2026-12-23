using Veil.Client.Core;
using Xunit;

namespace Veil.Tests;

public class DeviceSlotTests
{
    private sealed class Device : IPacketDevice
    {
        internal int Drains, Disposals;
        public void DiscardPending() => Drains++;
        public void Dispose() => Disposals++;
        public int Read(byte[] buffer, CancellationToken ct) => throw new IOException();
        public bool Write(byte[] packet, int length) => true;
    }

    [Fact]
    public async Task ReuseRequiresExclusiveUnchangedAuthorizationAndHealthyDevice()
    {
        using var slot = new DeviceSlot();
        var devices = new List<Device>();
        Task<IPacketDevice> Open(CancellationToken ct)
        {
            devices.Add(new Device());
            return Task.FromResult<IPacketDevice>(devices.Last());
        }
        Task<IPacketDevice> Get(string id) => slot.AcquireAsync(id, TimeSpan.FromSeconds(10), Open, default);
        var lease = await Get("one");
        await Assert.ThrowsAsync<IOException>(() => Get("one"));
        lease.Dispose();
        lease.Dispose();
        (await Get("one")).Dispose();
        Assert.Equal(1, Assert.Single(devices).Drains);
        using (var changed = await Get("new"))
        {
            Assert.Equal(1, devices[0].Disposals);
            Assert.Throws<IOException>(() => changed.Read([], default));
        }
        Assert.Equal(1, devices[1].Disposals);
        (await Get("new")).Dispose();
        slot.Dispose();
        Assert.Equal(1, devices[2].Disposals);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => Get("new"));
    }

    [Fact]
    public async Task HeldDeviceExpiresWithoutAnotherConnection()
    {
        using var slot = new DeviceSlot();
        var device = new Device();
        var lease = await slot.AcquireAsync("a", TimeSpan.FromMilliseconds(40),
            _ => Task.FromResult<IPacketDevice>(device), default);
        lease.Dispose();
        for (int i = 0; i < 100 && Volatile.Read(ref device.Disposals) == 0; i++) await Task.Delay(20);
        Assert.Equal(1, device.Disposals);
        var o = VeilNetTests.Config();
        o.InterfaceHoldSeconds = 31;
        Assert.Throws<ArgumentException>(() => new VeilNetPlan(o));
    }
}

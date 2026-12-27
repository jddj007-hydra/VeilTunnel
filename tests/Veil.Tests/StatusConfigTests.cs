using Veil.Client;
using Xunit;

namespace Veil.Tests;

public class StatusConfigTests
{
    [Fact]
    public void NodeNamesDoNotIdentifyTheConfiguration()
    {
        var path = Path.GetFullPath("production.json");
        var live = new UpStatus { Config = path };
        Assert.True(live.BelongsTo(path));
        Assert.False(live.BelongsTo(Path.GetFullPath("lab.json")));
        Assert.False(live.BelongsTo(null));
        Assert.False(new UpStatus().BelongsTo(""));
        Assert.Equal(OperatingSystem.IsWindows(), live.BelongsTo(path.ToUpperInvariant()));
    }

    [Theory]
    [InlineData("13389", true)]
    [InlineData(":13389", true)]
    [InlineData("localhost:13389", true)]
    [InlineData("127.0.0.1:13389", true)]
    [InlineData("0.0.0.0:13389", false)]
    [InlineData("13390", false)]
    [InlineData("0", false)]
    public void RdpRequiresTheBoundEndpoint(string local, bool expected)
    {
        var (live, opt) = RdpFixture(local);
        Assert.Equal(expected, RdpCommand.CanReuseListener(live, live.Config, opt, new CliState()));
    }

    [Fact]
    public void RdpRequiresTheSameConfigurationAndDestination()
    {
        var (live, opt) = RdpFixture("13389");
        var cli = new CliState { NoProbe = true };
        Assert.True(RdpCommand.CanReuseListener(live, live.Config, opt, cli));
        Assert.False(RdpCommand.CanReuseListener(live, Path.GetFullPath("other.json"), opt, cli));
        Assert.False(RdpCommand.CanReuseListener(null, live.Config, opt, cli));
        Assert.False(RdpCommand.CanReuseListener(live, live.Config, opt, new CliState { User = "other" }));

        var active = live.Nodes["desktop"];
        active.State = UpNodeStatus.Pending;
        Assert.False(RdpCommand.CanReuseListener(live, live.Config, opt, cli));
        active.State = UpNodeStatus.Listening;
        active.Remote = "127.0.0.1:22";
        Assert.False(RdpCommand.CanReuseListener(live, live.Config, opt, cli));
        active.Remote = opt.Remote;
        active.Site = "other";
        Assert.False(RdpCommand.CanReuseListener(live, live.Config, opt, cli));
        active.Site = opt.Site;
        active.Server = "wss://other.invalid/entry";
        Assert.False(RdpCommand.CanReuseListener(live, live.Config, opt, cli));
    }

    private static (UpStatus, ClientOptions) RdpFixture(string local)
    {
        var opt = new ClientOptions
        {
            Node = "desktop", Local = local, Remote = "127.0.0.1:3389",
            Server = new Uri("wss://relay.invalid/entry"), Site = "office"
        };
        var live = new UpStatus { Config = Path.GetFullPath("office.json") };
        live.Nodes["desktop"] = new UpNodeStatus
        {
            State = UpNodeStatus.Listening, Local = "127.0.0.1:13389",
            Remote = opt.Remote, Server = opt.Server.OriginalString, Site = opt.Site
        };
        return (live, opt);
    }
}

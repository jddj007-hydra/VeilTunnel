using Veil.Mesh;
using Veil.Server.Relay;
using Xunit;

namespace Veil.Tests;

public class MeshPublisherTests
{
    [Fact]
    public void OnlyExplicitPairsSeeFreshObservations()
    {
        string Key(int i) => Convert.ToBase64String(Enumerable.Repeat((byte)i, 32).ToArray());
        var config = new VeilRelayOptions
        {
            Sites = [new() { Id = "east", WgPublicKey = Key(1) }, new() { Id = "west", WgPublicKey = Key(2) },
                new() { Id = "other", WgPublicKey = Key(3) }]
        };
        var peers = WireGuard.Parse($"{Key(1)}\t192.0.2.1:122\n{Key(2)}\t192.0.2.2:123",
            $"{Key(1)}\t100\n{Key(2)}\t200");
        Assert.Empty(MeshPublisher.Select(config, peers, 201));
        config.Mesh = new() { Interface = "mesh", Pairs = [new() { A = "east", B = "west" }] };
        var updates = MeshPublisher.Select(config, peers, 201);
        Assert.Equal(2, updates.Count);
        var candidate = Assert.Single(updates["east"]);
        Assert.Equal(Key(2), candidate.Key);
        Assert.Equal("192.0.2.2:123", candidate.Endpoint);
        Assert.Equal(219, candidate.Expires);
        Assert.Equal(280, MeshPublisher.Select(config, peers, 279)["west"][0].Expires);
        Assert.False(MeshPublisher.Select(config, peers, 281).ContainsKey("west"));
        config.Sites[0].Enabled = false;
        Assert.Empty(MeshPublisher.Select(config, peers, 201));
        config.Sites[1].WgPublicKey = Key(1);
        Assert.Throws<InvalidDataException>(() => MeshPublisher.Select(config, peers, 201));
    }

    [Fact]
    public void ThreeSitesAreNotTransitiveAndRevocationIsLocal()
    {
        string Key(int i) => Convert.ToBase64String(Enumerable.Repeat((byte)i, 32).ToArray());
        var config = new VeilRelayOptions
        {
            Mesh = new() { Interface = "mesh", Pairs = [new() { A = "a", B = "b" }, new() { A = "b", B = "c" }] },
            Sites = [new() { Id = "a", WgPublicKey = Key(1) }, new() { Id = "b", WgPublicKey = Key(2) },
                new() { Id = "c", WgPublicKey = Key(3) }]
        };
        var peers = Enumerable.Range(1, 3).ToDictionary(Key,
            i => new Observation(WireGuard.ParseEndpoint($"192.0.2.{i}:51900"), 111));
        var update = MeshPublisher.Select(config, peers, 112);
        Assert.Equal(Key(2), Assert.Single(update["a"]).Key);
        Assert.Equal(Key(2), Assert.Single(update["c"]).Key);
        Assert.Equal(2, update["b"].Count);
        config.Mesh.Pairs.RemoveAt(0);
        update = MeshPublisher.Select(config, peers, 113);
        Assert.False(update.ContainsKey("a"));
        Assert.Equal(Key(3), Assert.Single(update["b"]).Key);
        Assert.Equal(Key(2), Assert.Single(update["c"]).Key);
        config.Mesh.Pairs.Add(new() { A = "C", B = "b" });
        Assert.Throws<InvalidDataException>(() => MeshPublisher.Validate(config));
    }
}

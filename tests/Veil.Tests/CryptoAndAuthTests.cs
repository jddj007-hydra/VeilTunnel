using System.Security.Cryptography;
using Veil.Core;
using Veil.Server.Relay;
using Xunit;

namespace Veil.Tests;

public sealed class CryptoAndAuthTests
{
    [Fact]
    public void AgentProof_VerifiesValidAndRejectsTamperedOrReplayed()
    {
        var transcript1 = RandomNumberGenerator.GetBytes(32);
        var transcript2 = RandomNumberGenerator.GetBytes(32);

        var proof = RelayProtocol.ComputeAgentProof("site-secret-123", "zhihui-01", transcript1);

        Assert.True(RelayProtocol.VerifyAgentProof("site-secret-123", "zhihui-01", transcript1, proof));
        Assert.False(RelayProtocol.VerifyAgentProof("wrong-secret", "zhihui-01", transcript1, proof));
        Assert.False(RelayProtocol.VerifyAgentProof("site-secret-123", "zhihui-02", transcript1, proof));
        Assert.False(RelayProtocol.VerifyAgentProof("site-secret-123", "zhihui-01", transcript2, proof));
        Assert.False(RelayProtocol.VerifyAgentProof("site-secret-123", "zhihui-01", transcript1, "not-base64!"));
    }

    [Fact]
    public void ClientProof_BindsUserSiteTargetAndTranscript()
    {
        var transcript1 = RandomNumberGenerator.GetBytes(32);
        var transcript2 = RandomNumberGenerator.GetBytes(32);

        var proof = RelayProtocol.ComputeClientProof(
            "user-secret", "customer-01", "zhihui-01", "127.0.0.1:3389", transcript1);

        Assert.True(RelayProtocol.VerifyClientProof(
            "user-secret", "customer-01", "zhihui-01", "127.0.0.1:3389", transcript1, proof));
        Assert.False(RelayProtocol.VerifyClientProof(
            "user-secret", "customer-01", "zhihui-01", "127.0.0.1:22", transcript1, proof));
        Assert.False(RelayProtocol.VerifyClientProof(
            "user-secret", "admin", "zhihui-01", "127.0.0.1:3389", transcript1, proof));
        Assert.False(RelayProtocol.VerifyClientProof(
            "user-secret", "customer-01", "zhihui-02", "127.0.0.1:3389", transcript1, proof));
        Assert.False(RelayProtocol.VerifyClientProof(
            "user-secret", "customer-01", "zhihui-01", "127.0.0.1:3389", transcript2, proof));
    }

    [Fact]
    public void AttachProof_SingleUseKeyBinding()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var otherKey = RandomNumberGenerator.GetBytes(32);
        var transcript = RandomNumberGenerator.GetBytes(32);

        var proof = RelayProtocol.ComputeAttachProof(key, "sess-abc", transcript);

        Assert.True(RelayProtocol.VerifyAttachProof(key, "sess-abc", transcript, proof));
        Assert.False(RelayProtocol.VerifyAttachProof(otherKey, "sess-abc", transcript, proof));
        Assert.False(RelayProtocol.VerifyAttachProof(key, "sess-xyz", transcript, proof));
    }

    [Fact]
    public void TargetMatcher_LoopbackAndCidrAndWildcardRules()
    {
        // Loopback aliases match each other
        Assert.True(TargetMatcher.IsAllowed("localhost:3389", ["127.0.0.1:3389"], allowWildcardStar: false));
        Assert.True(TargetMatcher.IsAllowed("[::1]:3389", ["127.0.0.1:3389"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("127.0.0.1:22", ["127.0.0.1:3389"], allowWildcardStar: false));

        // CIDR + exact port works on agent
        Assert.True(TargetMatcher.IsAllowed("192.168.10.42:3389", ["192.168.10.0/24:3389"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("192.168.11.42:3389", ["192.168.10.0/24:3389"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("192.168.10.42:22", ["192.168.10.0/24:3389"], allowWildcardStar: false));

        // Agent mode refuses dangerous wildcards
        Assert.False(TargetMatcher.IsAllowed("127.0.0.1:3389", ["*"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("127.0.0.1:3389", ["*:3389"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("127.0.0.1:3389", [":3389"], allowWildcardStar: false));
        Assert.False(TargetMatcher.IsAllowed("192.168.10.42:3389", ["192.168.10.0/24:*"], allowWildcardStar: false));

        // Relay ACL mode supports wildcards
        Assert.True(TargetMatcher.IsAllowed("127.0.0.1:3389", ["*"], allowWildcardStar: true));
        Assert.True(TargetMatcher.IsAllowed("192.168.10.42:3389", ["*:3389"], allowWildcardStar: true));
        Assert.True(TargetMatcher.IsAllowed("192.168.10.42:3389", [":3389"], allowWildcardStar: true));
        Assert.True(TargetMatcher.IsAllowed("192.168.10.42:8080", ["192.168.10.0/24:*"], allowWildcardStar: true));

        // Endpoint equality for target-swap protection
        Assert.True(TargetMatcher.NormalizedEquals("127.0.0.1:3389", "localhost:3389"));
        Assert.True(TargetMatcher.NormalizedEquals("[::1]:3389", "127.0.0.1:3389"));
        Assert.False(TargetMatcher.NormalizedEquals("127.0.0.1:3389", "127.0.0.1:22"));
    }

    [Fact]
    public void RelayAuth_EnforcesExpiryDisabledSiteAndTargetAcl()
    {
        var now = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var opts = new VeilRelayOptions
        {
            Sites =
            [
                new RelaySiteOptions { Id = "site-01", Token = "agent-tok-1", Enabled = true },
                new RelaySiteOptions { Id = "site-02", Token = "agent-tok-2", Enabled = false }
            ],
            Users =
            [
                new RelayUserOptions
                {
                    Name = "cust",
                    Token = "cust-tok",
                    Enabled = true,
                    ExpiresAt = now.AddHours(1),
                    AllowedSites = ["site-01"],
                    AllowedTargets = ["127.0.0.1:3389"]
                },
                new RelayUserOptions
                {
                    Name = "expired",
                    Token = "exp-tok",
                    Enabled = true,
                    ExpiresAt = now.AddMinutes(-1),
                    AllowedSites = ["*"],
                    AllowedTargets = ["*"]
                },
                new RelayUserOptions
                {
                    Name = "disabled",
                    Token = "dis-tok",
                    Enabled = false,
                    AllowedSites = ["*"],
                    AllowedTargets = ["*"]
                }
            ]
        };

        var th = RandomNumberGenerator.GetBytes(32);

        // Allowed
        var okProof = RelayProtocol.ComputeClientProof("cust-tok", "cust", "site-01", "127.0.0.1:3389", th);
        var rOk = VeilRelayAuth.AuthenticateAndAuthorizeClient(opts, "cust", "site-01", "127.0.0.1:3389", th, okProof, now);
        Assert.True(rOk.Ok);

        // Anonymous lookup (empty user) still works with matching token
        var anonProof = RelayProtocol.ComputeClientProof("cust-tok", "", "site-01", "127.0.0.1:3389", th);
        var rAnon = VeilRelayAuth.AuthenticateAndAuthorizeClient(opts, "", "site-01", "127.0.0.1:3389", th, anonProof, now);
        Assert.True(rAnon.Ok);
        Assert.Equal("cust", rAnon.User!.Name);

        // Disallowed target (SSH 22)
        var sshProof = RelayProtocol.ComputeClientProof("cust-tok", "cust", "site-01", "127.0.0.1:22", th);
        var rSsh = VeilRelayAuth.AuthenticateAndAuthorizeClient(opts, "cust", "site-01", "127.0.0.1:22", th, sshProof, now);
        Assert.False(rSsh.Ok);
        Assert.Equal(RelayProtocol.StatusForbidden, rSsh.FailStatus);

        // Expired token
        var expProof = RelayProtocol.ComputeClientProof("exp-tok", "expired", "site-01", "127.0.0.1:3389", th);
        var rExp = VeilRelayAuth.AuthenticateAndAuthorizeClient(opts, "expired", "site-01", "127.0.0.1:3389", th, expProof, now);
        Assert.False(rExp.Ok);
        Assert.Equal(RelayProtocol.StatusUnauthorized, rExp.FailStatus);
        Assert.Contains("expired", rExp.FailReason, StringComparison.OrdinalIgnoreCase);

        // Disabled user
        var disProof = RelayProtocol.ComputeClientProof("dis-tok", "disabled", "site-01", "127.0.0.1:3389", th);
        var rDis = VeilRelayAuth.AuthenticateAndAuthorizeClient(opts, "disabled", "site-01", "127.0.0.1:3389", th, disProof, now);
        Assert.False(rDis.Ok);
        Assert.Equal(RelayProtocol.StatusUnauthorized, rDis.FailStatus);
    }
}

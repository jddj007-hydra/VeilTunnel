using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Veil.Core;

namespace Veil.Server.Relay;

/// <summary>
/// Process-wide state for Mode D Reverse Relay: online site agents, pending session
/// rendezvous, active spliced sessions, concurrency limits, and config hot-reload eviction.
/// </summary>
public sealed class VeilRelayRegistry : IDisposable
{
    private readonly IOptionsMonitor<VeilRelayOptions> _options;
    private readonly ILogger<VeilRelayRegistry> _logger;
    private readonly IDisposable? _reloadSub;

    private readonly ConcurrentDictionary<string, AgentControlHandle> _agents = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, PendingSession> _pending = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveSession> _active = new(StringComparer.Ordinal);
    private readonly object _limitGate = new();

    public VeilRelayRegistry(IOptionsMonitor<VeilRelayOptions> options, ILogger<VeilRelayRegistry> logger)
    {
        _options = options;
        _logger = logger;
        _reloadSub = _options.OnChange(ReconcileConfig);
    }

    public int OnlineAgentCount => _agents.Count;
    internal long ActiveRelayBytes => _active.Values.Sum(s =>
        Interlocked.Read(ref s.BytesClientToAgent) + Interlocked.Read(ref s.BytesAgentToClient));
    public int ActiveSessionCount => _active.Count;

    internal AgentControlHandle? GetOnlineAgent(string siteId)
        => _agents.TryGetValue(siteId, out var h) ? h : null;

    internal void RegisterAgent(AgentControlHandle handle)
    {
        AgentControlHandle? replaced = null;
        _agents.AddOrUpdate(
            handle.SiteId,
            handle,
            (_, existing) =>
            {
                replaced = existing;
                return handle;
            });

        if (replaced is not null && !ReferenceEquals(replaced, handle))
        {
            _logger.LogInformation(
                "Site {Site} re-registered ({NewConn}); closing previous control connection ({OldConn})",
                handle.SiteId,
                handle.ConnectionId,
                replaced.ConnectionId);
            replaced.Cancel();
        }
    }

    internal void UnregisterAgent(string siteId, string connectionId)
    {
        if (_agents.TryGetValue(siteId, out var current) && current.ConnectionId == connectionId)
        {
            _agents.TryRemove(new KeyValuePair<string, AgentControlHandle>(siteId, current));
        }
    }

    internal bool TryEnterSession(
        string sessionId,
        RelaySiteOptions site,
        RelayUserOptions user,
        string target,
        string clientIp,
        VeilRelayOptions opts,
        out ActiveSession? session,
        out string? rejectReason)
    {
        lock (_limitGate)
        {
            if (opts.MaxSessions > 0 && _active.Count >= opts.MaxSessions)
            {
                session = null;
                rejectReason = "relay max sessions reached";
                return false;
            }

            if (site.MaxSessions > 0)
            {
                var siteCount = _active.Values.Count(s =>
                    string.Equals(s.SiteId, site.Id, StringComparison.OrdinalIgnoreCase));
                if (siteCount >= site.MaxSessions)
                {
                    session = null;
                    rejectReason = $"site '{site.Id}' max sessions reached";
                    return false;
                }
            }

            if (user.MaxSessions > 0)
            {
                var userCount = _active.Values.Count(s =>
                    string.Equals(s.UserName, user.Name, StringComparison.OrdinalIgnoreCase));
                if (userCount >= user.MaxSessions)
                {
                    session = null;
                    rejectReason = $"user '{user.Name}' max sessions reached";
                    return false;
                }
            }

            session = new ActiveSession(
                sessionId,
                site.Id.Trim(),
                user.Name.Trim(),
                VeilRelayAuth.TokenFingerprint(user.Token),
                target,
                clientIp);
            _active[sessionId] = session;
            rejectReason = null;
            return true;
        }
    }

    internal void ExitSession(string sessionId)
    {
        if (_active.TryRemove(sessionId, out var session))
            session.Dispose();
    }

    internal PendingSession CreatePending(string sessionId, string siteId, string userName, string target)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var pending = new PendingSession(sessionId, key, siteId, userName, target);
        _pending[sessionId] = pending;
        return pending;
    }

    internal void RemovePending(string sessionId)
    {
        if (_pending.TryRemove(sessionId, out var p))
            p.Dispose();
    }

    internal bool TryRejectPending(string sessionId, string fromSiteId, byte status, string message)
    {
        if (!_pending.TryGetValue(sessionId, out var pending))
            return false;

        if (!string.Equals(pending.SiteId, fromSiteId, StringComparison.OrdinalIgnoreCase))
            return false;

        if (_pending.TryRemove(sessionId, out var removed))
        {
            removed.Tcs.TrySetResult(AttachOutcome.Rejected(status, message));
            removed.Dispose();
            return true;
        }

        return false;
    }

    internal (bool Ok, byte FailStatus, string FailReason, Task? WaitCompletion) TryAttachAgent(
        string sessionId,
        ReadOnlySpan<byte> transcriptHash,
        string? proof,
        IFrameLink agentWs,
        SealedChannel agentChannel,
        bool networkKeepAlive)
    {
        if (!_pending.TryGetValue(sessionId, out var pending))
            return (false, RelayProtocol.StatusTimeout, "unknown or expired session", null);

        if (!RelayProtocol.VerifyAttachProof(pending.AttachKey, sessionId, transcriptHash, proof))
            return (false, RelayProtocol.StatusUnauthorized, "invalid attach proof", null);

        if (!_pending.TryRemove(sessionId, out var claimed))
            return (false, RelayProtocol.StatusBadRequest, "session already claimed", null);

        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!claimed.Tcs.TrySetResult(AttachOutcome.Attached(agentWs, agentChannel, done, networkKeepAlive)))
        {
            claimed.Dispose();
            return (false, RelayProtocol.StatusTimeout, "client disconnected", null);
        }

        claimed.Dispose();
        return (true, RelayProtocol.StatusOk, string.Empty, done.Task);
    }

    /// <summary>
    /// Hot-reload enforcement: immediately evict agents/sessions whose site or user was
    /// removed, disabled, expired, or had its token rotated. Untouched sites/users stay connected.
    /// </summary>
    internal void ReconcileConfig(VeilRelayOptions opts)
    {
        var now = DateTimeOffset.UtcNow;

        foreach (var kv in _agents)
        {
            var handle = kv.Value;
            var site = opts.Sites.FirstOrDefault(s =>
                !string.IsNullOrWhiteSpace(s.Id) &&
                string.Equals(s.Id.Trim(), handle.SiteId, StringComparison.OrdinalIgnoreCase));

            if (site is null ||
                !site.Enabled ||
                string.IsNullOrWhiteSpace(site.Token) ||
                !string.Equals(VeilRelayAuth.TokenFingerprint(site.Token), handle.TokenFingerprint, StringComparison.Ordinal))
            {
                _logger.LogWarning("Config reload evicted agent for site {Site}", handle.SiteId);
                handle.Cancel();
            }
        }

        foreach (var kv in _active)
        {
            var sess = kv.Value;
            var site = opts.Sites.FirstOrDefault(s =>
                !string.IsNullOrWhiteSpace(s.Id) &&
                string.Equals(s.Id.Trim(), sess.SiteId, StringComparison.OrdinalIgnoreCase));

            var user = opts.Users.FirstOrDefault(u =>
                !string.IsNullOrWhiteSpace(u.Name) &&
                string.Equals(u.Name.Trim(), sess.UserName, StringComparison.OrdinalIgnoreCase));

            var siteOk = site is not null && site.Enabled &&
                         ((!TargetMatcher.IsNetwork(sess.Target) && site.AllowedTargets is not { Count: > 0 }) ||
                          TargetMatcher.IsAllowed(sess.Target, site.AllowedTargets, allowWildcardStar: true));

            var userOk = user is not null &&
                         user.Enabled &&
                         (user.ExpiresAt is null || now <= user.ExpiresAt) &&
                         string.Equals(VeilRelayAuth.TokenFingerprint(user.Token), sess.UserTokenFingerprint, StringComparison.Ordinal) &&
                         VeilRelayAuth.IsSiteAllowed(sess.SiteId, user.AllowedSites) &&
                         TargetMatcher.IsAllowed(sess.Target, user.AllowedTargets, allowWildcardStar: true);

            if (!siteOk || !userOk)
            {
                _logger.LogWarning(
                    "[{Id}] Config reload terminated active session user={User} site={Site} target={Target}",
                    sess.SessionId,
                    sess.UserName,
                    sess.SiteId,
                    sess.Target);
                sess.Cancel();
            }
        }
    }

    public RelayStatusSnapshot GetSnapshot(VeilRelayOptions opts)
    {
        var sessionsBySite = _active.Values
            .GroupBy(s => s.SiteId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var siteRows = new List<RelaySiteStatus>();
        foreach (var site in opts.Sites)
        {
            var id = site.Id.Trim();
            _agents.TryGetValue(id, out var agent);
            sessionsBySite.TryGetValue(id, out var siteSessions);

            siteRows.Add(new RelaySiteStatus
            {
                Id = id,
                DisplayName = site.DisplayName,
                Enabled = site.Enabled,
                Online = agent is not null,
                Hostname = agent?.Hostname,
                Version = agent?.Version,
                RemoteIp = agent?.RemoteIp,
                ConnectedAt = agent?.ConnectedAt,
                LastSeenAt = agent?.LastSeenAt,
                AdvertisedTargets = agent?.AdvertisedTargets ?? [],
                ActiveSessions = siteSessions?.Count ?? 0,
                ActiveUsers = siteSessions?
                    .Select(s => s.UserName)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                    .ToList() ?? []
            });
        }

        return new RelayStatusSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            OnlineSites = _agents.Count,
            TotalSites = opts.Sites.Count,
            ActiveSessions = _active.Count,
            Sites = siteRows
        };
    }

    public void Dispose()
    {
        _reloadSub?.Dispose();
        foreach (var a in _agents.Values)
            a.Cancel();
        foreach (var s in _active.Values)
            s.Cancel();
    }
}

internal sealed class AgentControlHandle
{
    public volatile bool MeshReady;
    public required string ConnectionId { get; init; }
    public required string SiteId { get; init; }
    public required string TokenFingerprint { get; init; }
    public required string RemoteIp { get; init; }
    public string? Hostname { get; init; }
    public string? Version { get; init; }
    public IReadOnlyList<string> AdvertisedTargets { get; init; } = [];
    public DateTimeOffset ConnectedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public required SealedChannel Channel { get; init; }
    public required CancellationTokenSource Cts { get; init; }

    public Task SendDialAsync(RelayProtocol.RelayDialCommand cmd, CancellationToken ct)
    {
        var frame = RelayProtocol.EncodeJsonFrame(RelayProtocol.MsgRelayDial, cmd);
        return Channel.SendSealedAsync(frame, ct);
    }

    public void Cancel()
    {
        try { Cts.Cancel(); } catch { /* ignore */ }
    }
}

internal sealed class PendingSession : IDisposable
{
    public string SessionId { get; }
    public byte[] AttachKey { get; }
    public string SiteId { get; }
    public string UserName { get; }
    public string Target { get; }
    public TaskCompletionSource<AttachOutcome> Tcs { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public PendingSession(string sessionId, byte[] attachKey, string siteId, string userName, string target)
    {
        SessionId = sessionId;
        AttachKey = attachKey;
        SiteId = siteId;
        UserName = userName;
        Target = target;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(AttachKey);
    }
}

internal readonly record struct AttachOutcome(
    bool Ok,
    IFrameLink? AgentWs,
    SealedChannel? AgentChannel,
    TaskCompletionSource? Completed,
    byte FailStatus,
    string FailMessage,
    bool NetworkKeepAlive = false)
{
    public static AttachOutcome Attached(IFrameLink ws, SealedChannel ch, TaskCompletionSource done, bool networkKeepAlive)
        => new(true, ws, ch, done, RelayProtocol.StatusOk, string.Empty, networkKeepAlive);

    public static AttachOutcome Rejected(byte status, string msg)
        => new(false, null, null, null, status, msg);
}

internal sealed class ActiveSession : IDisposable
{
    public string SessionId { get; }
    public string SiteId { get; }
    public string UserName { get; }
    public string UserTokenFingerprint { get; }
    public string Target { get; }
    public string ClientIp { get; }
    public DateTimeOffset StartedAt { get; } = DateTimeOffset.UtcNow;
    public CancellationTokenSource Cts { get; } = new();
    public long BytesClientToAgent;
    public long BytesAgentToClient;

    public ActiveSession(
        string sessionId,
        string siteId,
        string userName,
        string userTokenFingerprint,
        string target,
        string clientIp)
    {
        SessionId = sessionId;
        SiteId = siteId;
        UserName = userName;
        UserTokenFingerprint = userTokenFingerprint;
        Target = target;
        ClientIp = clientIp;
    }

    public void Cancel()
    {
        try { Cts.Cancel(); } catch { /* ignore */ }
    }

    public void Dispose()
    {
        Cts.Dispose();
    }
}

public sealed class RelayStatusSnapshot
{
    public DateTimeOffset Timestamp { get; init; }
    public int OnlineSites { get; init; }
    public int TotalSites { get; init; }
    public int ActiveSessions { get; init; }
    public List<RelaySiteStatus> Sites { get; init; } = [];
}

public sealed class RelaySiteStatus
{
    public string Id { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public bool Enabled { get; init; }
    public bool Online { get; init; }
    public string? Hostname { get; init; }
    public string? Version { get; init; }
    public string? RemoteIp { get; init; }
    public DateTimeOffset? ConnectedAt { get; init; }
    public DateTimeOffset? LastSeenAt { get; init; }
    public IReadOnlyList<string> AdvertisedTargets { get; init; } = [];
    public int ActiveSessions { get; init; }
    public List<string> ActiveUsers { get; init; } = [];
}

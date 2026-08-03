using System.Collections.Concurrent;

namespace Veil.Server;

/// <summary>
/// Process-wide session limiter shared by middleware and endpoint hosts.
/// </summary>
public sealed class VeilSessionGate
{
    private readonly ConcurrentDictionary<string, byte> _sessions = new();

    public int Count => _sessions.Count;

    public bool TryEnter(string sessionId, int maxSessions)
    {
        if (maxSessions > 0 && _sessions.Count >= maxSessions)
            return false;

        _sessions[sessionId] = 0;

        // Re-check after insert to close a small race under load.
        if (maxSessions > 0 && _sessions.Count > maxSessions)
        {
            _sessions.TryRemove(sessionId, out _);
            return false;
        }

        return true;
    }

    public void Exit(string sessionId) => _sessions.TryRemove(sessionId, out _);
}

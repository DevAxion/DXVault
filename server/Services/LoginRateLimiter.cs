using System.Collections.Concurrent;

namespace DXVault.Server.Services;

/// <summary>
/// Brute-force protection for /api/auth/login tracking failed attempts per client IP + username.
/// </summary>
public sealed class LoginRateLimiter
{
    private sealed class AttemptState
    {
        public readonly object Sync = new();
        public readonly Queue<DateTimeOffset> Failures = new();
        public DateTimeOffset? LockedUntilUtc;
    }

    private readonly int _maxFailures;
    private readonly TimeSpan _window;
    private readonly TimeSpan _lockoutDuration;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly ConcurrentDictionary<string, AttemptState> _states = new(StringComparer.OrdinalIgnoreCase);

    public LoginRateLimiter(
        int maxFailures = 5,
        TimeSpan? window = null,
        TimeSpan? lockoutDuration = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _maxFailures = Math.Max(1, maxFailures);
        _window = window ?? TimeSpan.FromMinutes(5);
        _lockoutDuration = lockoutDuration ?? TimeSpan.FromMinutes(5);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public bool CheckAllowed(string key, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (!_states.TryGetValue(key, out var st))
            return true;

        var now = _utcNow();
        lock (st.Sync)
        {
            if (st.LockedUntilUtc is { } until)
            {
                if (now < until)
                {
                    retryAfter = until - now;
                    return false;
                }
                st.LockedUntilUtc = null;
                st.Failures.Clear();
            }
            return true;
        }
    }

    /// <summary>
    /// Records a failed login attempt. Returns true on the exact attempt that triggers a lockout.
    /// </summary>
    public bool RecordFailure(string key)
    {
        var now = _utcNow();
        var st = _states.GetOrAdd(key, _ => new AttemptState());
        lock (st.Sync)
        {
            while (st.Failures.Count > 0 && now - st.Failures.Peek() > _window)
                st.Failures.Dequeue();

            st.Failures.Enqueue(now);
            if (st.Failures.Count >= _maxFailures && (st.LockedUntilUtc is null || now >= st.LockedUntilUtc.Value))
            {
                st.LockedUntilUtc = now + _lockoutDuration;
                return true;
            }
            return false;
        }
    }

    public void RecordSuccess(string key)
    {
        _states.TryRemove(key, out _);
    }
}

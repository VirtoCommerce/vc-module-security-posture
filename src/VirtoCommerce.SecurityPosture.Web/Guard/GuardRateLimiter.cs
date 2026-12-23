using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Fixed one-minute windows per key, in memory (per platform instance). Counters of past windows are dropped when a new
/// window starts.
/// </summary>
public class GuardRateLimiter(ISecurityPostureClock clock)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private sealed class Counter
    {
        public long WindowStart;
        public int Count;
    }

    private readonly ConcurrentDictionary<string, Counter> _counters = new(StringComparer.OrdinalIgnoreCase);
    private long _lastCleanupWindow;

    /// <summary>Counts one request; false (with the time until the window ends) when the key is over the limit.</summary>
    public bool TryAcquire(string key, int limit, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (limit <= 0 || string.IsNullOrEmpty(key))
        {
            return true;
        }

        var now = clock.UtcNow.Ticks;
        var windowStart = now - now % Window.Ticks;
        Cleanup(windowStart);

        var counter = _counters.GetOrAdd(key, _ => new Counter { WindowStart = windowStart });
        int count;
        lock (counter)
        {
            if (counter.WindowStart != windowStart)
            {
                counter.WindowStart = windowStart;
                counter.Count = 0;
            }
            count = ++counter.Count;
        }

        if (count <= limit)
        {
            return true;
        }
        retryAfter = TimeSpan.FromTicks(windowStart + Window.Ticks - now);
        return false;
    }

    /// <summary>True (with the time until the window ends) when the key has reached the limit in this window; counts nothing.</summary>
    public bool IsOver(string key, int limit, out TimeSpan retryAfter)
    {
        retryAfter = TimeSpan.Zero;
        if (limit <= 0 || string.IsNullOrEmpty(key))
        {
            return false;
        }
        var now = clock.UtcNow.Ticks;
        var windowStart = now - now % Window.Ticks;
        if (!_counters.TryGetValue(key, out var counter))
        {
            return false;
        }
        int count;
        lock (counter)
        {
            count = counter.WindowStart == windowStart ? counter.Count : 0;
        }
        if (count < limit)
        {
            return false;
        }
        retryAfter = TimeSpan.FromTicks(windowStart + Window.Ticks - now);
        return true;
    }

    /// <summary>Counts one event for the key (a failed sign-in) without asking for a permit.</summary>
    public void Record(string key) => TryAcquire(key, int.MaxValue, out _);

    public int Count => _counters.Count;

    private void Cleanup(long windowStart)
    {
        var last = Interlocked.Read(ref _lastCleanupWindow);
        if (last == windowStart || Interlocked.CompareExchange(ref _lastCleanupWindow, windowStart, last) != last)
        {
            return;
        }
        foreach (var stale in _counters.Where(x => x.Value.WindowStart < windowStart).Select(x => x.Key).ToList())
        {
            _counters.TryRemove(stale, out _);
        }
    }
}

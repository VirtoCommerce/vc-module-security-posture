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

    /// <summary>Gives back one request of the key's current window: a sign-in that succeeded doesn't count.</summary>
    public void Refund(string key)
    {
        if (string.IsNullOrEmpty(key) || !_counters.TryGetValue(key, out var counter))
        {
            return;
        }
        var now = clock.UtcNow.Ticks;
        var windowStart = now - now % Window.Ticks;
        lock (counter)
        {
            if (counter.WindowStart == windowStart && counter.Count > 0)
            {
                counter.Count--;
            }
        }
    }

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

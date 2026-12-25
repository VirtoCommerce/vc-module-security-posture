using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using RedLockNet;
using StackExchange.Redis;

namespace VirtoCommerce.SecurityPosture.Data.Compat;

// Stable 14 (platform 3.1007) has IDistributedLockService (run a delegate under a lock) but no lock handle. The module
// keeps its handle shape: RedLock across the cluster when the platform registered it (Redis configured), else in-process.

public interface IDistributedLockHandle : IAsyncDisposable;

public interface IDistributedLock
{
    /// <summary>Acquires the lock, waiting up to <paramref name="timeout"/> (30 seconds by default).</summary>
    /// <exception cref="DistributedLockTimeoutException">Another holder kept the lock for the whole timeout.</exception>
    /// <exception cref="DistributedLockUnavailableException">Redis could not be reached.</exception>
    Task<IDistributedLockHandle> AcquireAsync(string resource, TimeSpan? timeout = null, CancellationToken cancellationToken = default);
}

public class DistributedLockTimeoutException(string resource)
    : Exception($"The lock '{resource}' is held by another process.");

public class DistributedLockUnavailableException(string resource, Exception inner)
    : Exception($"The lock store didn't answer for '{resource}'.", inner);

public sealed class SecurityPostureDistributedLock(IServiceProvider services) : IDistributedLock
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Expiry = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Retry = TimeSpan.FromMilliseconds(500);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Local = new(StringComparer.Ordinal);

    public async Task<IDistributedLockHandle> AcquireAsync(string resource, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var wait = timeout ?? DefaultTimeout;
        var factory = services.GetService<IDistributedLockFactory>();
        if (factory is null)
        {
            var semaphore = Local.GetOrAdd(resource, _ => new SemaphoreSlim(1, 1));
            if (!await semaphore.WaitAsync(wait, cancellationToken))
            {
                throw new DistributedLockTimeoutException(resource);
            }
            return new LocalHandle(semaphore);
        }

        IRedLock redLock;
        try
        {
            // RedLock extends the lock while it is held, so the expiry only bounds a crashed holder
            redLock = await factory.CreateLockAsync(resource, Expiry, wait, Retry, cancellationToken);
        }
        catch (RedisException ex)
        {
            throw new DistributedLockUnavailableException(resource, ex);
        }
        if (!redLock.IsAcquired)
        {
            redLock.Dispose();
            if (redLock.Status == RedLockStatus.NoQuorum)
            {
                throw new DistributedLockUnavailableException(resource, new InvalidOperationException(redLock.Status.ToString()));
            }
            throw new DistributedLockTimeoutException(resource);
        }
        return new RedLockHandle(redLock);
    }

    private sealed class LocalHandle(SemaphoreSlim semaphore) : IDistributedLockHandle
    {
        private int _released;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                semaphore.Release();
            }
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RedLockHandle(IRedLock redLock) : IDistributedLockHandle
    {
        public ValueTask DisposeAsync()
        {
            redLock.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

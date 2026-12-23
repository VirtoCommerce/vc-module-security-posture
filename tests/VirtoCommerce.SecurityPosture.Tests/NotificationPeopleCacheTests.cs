using System.Threading.Tasks;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Caching;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.SecurityPosture.Data.Notifications;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>The email recipients stay cached until a user or a user's roles change: a deleted person drops out at once.</summary>
public class NotificationPeopleCacheTests
{
    [Fact]
    public async Task UserEvents_ExpireTheCachedRecipients()
    {
        var cache = new PlatformMemoryCache(new MemoryCache(new MemoryCacheOptions()), Options.Create(new CachingOptions()), NullLogger<PlatformMemoryCache>.Instance);
        var reads = 0;
        Task<int> Read() => cache.GetOrCreateExclusiveAsync("people", options =>
        {
            options.AddExpirationToken(NotificationPeopleCacheRegion.CreateChangeToken());
            return Task.FromResult(++reads);
        });
        var invalidator = new NotificationPeopleCacheInvalidator();

        Assert.Equal(1, await Read());
        Assert.Equal(1, await Read());

        await invalidator.Handle(new UserChangedEvent([new GenericChangedEntry<ApplicationUser>(new ApplicationUser(), EntryState.Deleted)]));
        Assert.Equal(2, await Read());

        await invalidator.Handle(new UserRoleRemovedEvent(new ApplicationUser(), "Security officer"));
        Assert.Equal(3, await Read());
    }
}

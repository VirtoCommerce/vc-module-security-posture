using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security.Events;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>
/// A user created, changed or deleted, or given or taken a role: the email recipients are read again. Role permission
/// changes expire the platform's SecurityCacheRegion, which the cached list also listens to.
/// </summary>
public class NotificationPeopleCacheInvalidator :
    IEventHandler<UserChangedEvent>, IEventHandler<UserRoleAddedEvent>, IEventHandler<UserRoleRemovedEvent>
{
    public Task Handle(UserChangedEvent message) => Expire();

    public Task Handle(UserRoleAddedEvent message) => Expire();

    public Task Handle(UserRoleRemovedEvent message) => Expire();

    private static Task Expire()
    {
        NotificationPeopleCacheRegion.ExpireRegion();
        return Task.CompletedTask;
    }
}

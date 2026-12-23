using VirtoCommerce.Platform.Core.Caching;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>The people who receive the security emails; expired when a user or a user's roles change.</summary>
public class NotificationPeopleCacheRegion : CancellableCacheRegion<NotificationPeopleCacheRegion>;

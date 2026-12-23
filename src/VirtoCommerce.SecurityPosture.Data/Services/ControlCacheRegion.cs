using VirtoCommerce.Platform.Core.Caching;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Cache region of the active controls; expiring it reaches every node of a scaled-out platform.</summary>
public class ControlCacheRegion : CancellableCacheRegion<ControlCacheRegion>
{
}

using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>The guard settings the enforcement reads on every guarded request.</summary>
public class GuardEnforcementSnapshot
{
    public GuardMode Mode { get; init; } = GuardMode.Observe;
    public int SignInPerMinute { get; init; } = ModuleConstants.Settings.Guard.DefaultSignInPerMinute;
    public int SecurityApiPerMinute { get; init; } = ModuleConstants.Settings.Guard.DefaultSecurityApiPerMinute;
    public bool RateLimited => Mode == GuardMode.Protect;
}

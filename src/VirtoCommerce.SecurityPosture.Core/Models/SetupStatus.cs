namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>What the home's setup stages read: roles and the signed-in user's own approval right.</summary>
public class SetupStatus
{
    public SecurityRoleCounts Roles { get; set; } = new();
    /// <summary>The signed-in user holds security-posture:approve.</summary>
    public bool CanApprove { get; set; }
    /// <summary>The security emails: whether they can be sent and who receives them.</summary>
    public NotificationsStatus Notifications { get; set; } = new();
}

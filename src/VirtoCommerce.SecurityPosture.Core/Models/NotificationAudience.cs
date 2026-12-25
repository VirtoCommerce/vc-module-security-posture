namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Who an email is for: the people with the module's roles, then the extra addresses of the settings.</summary>
public enum NotificationAudience
{
    /// <summary>Security officers: roles with security-posture:manage.</summary>
    Officers,
    /// <summary>Approvers: roles with security-posture:approve.</summary>
    Approvers,
    /// <summary>Both: guard alerts and digests.</summary>
    OfficersAndApprovers,
}

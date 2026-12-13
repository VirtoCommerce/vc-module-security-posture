namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Who holds the Security Posture roles. Administrators hold every permission without a role and aren't counted.</summary>
public class SecurityRoleCounts
{
    /// <summary>Active users whose roles grant security-posture:manage.</summary>
    public int Officers { get; set; }
    /// <summary>Active users whose roles grant security-posture:approve.</summary>
    public int Approvers { get; set; }
    /// <summary>Someone other than an officer can approve, so an officer's change finds a second person.</summary>
    public bool SeparateApprover { get; set; }
    /// <summary>Roles that grant both manage and approve, which lets one person propose and approve.</summary>
    public int RolesWithManageAndApprove { get; set; }
}

/// <summary>What the home's setup stages read: roles and the signed-in user's own approval right.</summary>
public class SetupStatus
{
    public SecurityRoleCounts Roles { get; set; } = new();
    /// <summary>The signed-in user holds security-posture:approve.</summary>
    public bool CanApprove { get; set; }
}

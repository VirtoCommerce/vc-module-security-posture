using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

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

/// <summary>What the home's setup stages read: roles, temporary approvers and the signed-in user's own approval rights.</summary>
public class SetupStatus
{
    public SecurityRoleCounts Roles { get; set; } = new();
    /// <summary>Temporary approvers in force now (only while preview features are on).</summary>
    public int ActiveGrants { get; set; }
    /// <summary>The signed-in user holds security-posture:approve.</summary>
    public bool CanApprove { get; set; }
    /// <summary>The signed-in user's own temporary approver grant, if one is in force.</summary>
    public ApproverGrant MyGrant { get; set; }
}

/// <summary>
/// Approval rights for a while: the person may approve fixes, risk acceptances of at most <see cref="ApproverGrant.MaxRiskDays"/> days and
/// medium or low Guard requests, never what the person who granted them asked for. Ends at <see cref="ValidUntil"/> or when revoked.
/// </summary>
public class ApproverGrant : AuditableEntity
{
    public const int MaxDays = 30;
    public const int MaxRiskDays = 30;

    public string UserId { get; set; }
    public string UserName { get; set; }
    public DateTime ValidUntil { get; set; }
    public string Reason { get; set; }
    /// <summary>The user name of whoever granted it (CreatedBy holds the same).</summary>
    public string GrantedBy { get; set; }
    public DateTime? RevokedDate { get; set; }
    public string RevokedBy { get; set; }

    public bool IsActive(DateTime now) => RevokedDate is null && ValidUntil > now;
}

public class ApproverGrantRequest
{
    public string UserId { get; set; }
    /// <summary>1 to 30 days.</summary>
    public int Days { get; set; }
    public string Reason { get; set; }
}

public class ApproverGrantList
{
    public IList<ApproverGrant> Results { get; set; } = [];
}

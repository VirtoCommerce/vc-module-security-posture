namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The kinds of email the module sends.</summary>
public static class SecurityMailKinds
{
    public const string Findings = "findings";
    public const string GuardBlocked = "guard-blocked";
    public const string GuardEmergencyAccess = "guard-emergency-access";
    public const string GuardAccessRequested = "guard-access-requested";
    public const string GuardLeaveProtectRequested = "guard-leave-protect-requested";
    public const string DailyDigest = "daily-digest";
    public const string WeeklyDigest = "weekly-digest";
}

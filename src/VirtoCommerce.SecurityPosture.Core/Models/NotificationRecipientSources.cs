namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Why someone receives the emails.</summary>
public static class NotificationRecipientSources
{
    public const string Officer = "officer";
    public const string Approver = "approver";
    /// <summary>Nobody holds the role yet: administrators receive the emails until someone does.</summary>
    public const string Administrator = "administrator";
    /// <summary>An address of SecurityPosture.Notifications.AdditionalRecipients.</summary>
    public const string Setting = "setting";
}

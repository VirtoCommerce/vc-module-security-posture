namespace VirtoCommerce.SecurityPosture.Core.Models;

public class NotificationTestResult
{
    /// <summary>How many emails were queued; 0 without the Notifications module or without recipients.</summary>
    public int Sent { get; set; }
}

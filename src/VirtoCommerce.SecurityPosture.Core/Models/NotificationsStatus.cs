using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>What the setup screen shows about the emails.</summary>
public class NotificationsStatus
{
    /// <summary>The Notifications module is installed: emails can be sent at all.</summary>
    public bool Available { get; set; }
    /// <summary>SecurityPosture.Notifications.Enabled.</summary>
    public bool Enabled { get; set; }
    public IList<NotificationRecipient> Recipients { get; set; } = [];
}

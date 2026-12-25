using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class NotificationRecipient
{
    /// <summary>The platform user name; empty for an address of the settings that belongs to no user.</summary>
    public string UserName { get; set; }
    public string Email { get; set; }
    public IList<string> Sources { get; set; } = [];
}

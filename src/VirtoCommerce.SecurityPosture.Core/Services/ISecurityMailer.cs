using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>Sends the module's emails. Without the Notifications module it is a no-op and <see cref="IsAvailable"/> is false.</summary>
public interface ISecurityMailer
{
    bool IsAvailable { get; }

    /// <summary>Queues one email per recipient; returns how many were queued.</summary>
    Task<int> SendAsync(SecurityMail mail, IList<NotificationRecipient> recipients);
}

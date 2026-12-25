using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>Without the Notifications module: nothing is sent.</summary>
public class NullSecurityMailer : ISecurityMailer
{
    public bool IsAvailable => false;

    public Task<int> SendAsync(SecurityMail mail, IList<NotificationRecipient> recipients) => Task.FromResult(0);
}

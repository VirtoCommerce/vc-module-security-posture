using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>
/// Who receives an email: the people with the module's roles (administrators while nobody holds the role), then the
/// extra addresses of the settings, one email per address.
/// </summary>
public interface INotificationRecipientService
{
    Task<IList<NotificationRecipient>> GetRecipientsAsync(NotificationAudience audience, string exceptUserName = null, bool includeAdditional = true);

    Task<NotificationsStatus> GetStatusAsync();
}

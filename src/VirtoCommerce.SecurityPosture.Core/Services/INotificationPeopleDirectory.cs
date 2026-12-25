using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>The back-office users who could receive the emails: administrators and holders of the module's roles.</summary>
public interface INotificationPeopleDirectory
{
    Task<IList<NotificationPerson>> GetPeopleAsync();
}

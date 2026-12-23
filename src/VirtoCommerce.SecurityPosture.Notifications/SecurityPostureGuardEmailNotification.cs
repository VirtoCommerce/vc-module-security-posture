using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Notifications;

/// <summary>A change the guard stopped, emergency access, or a request waiting for an approver. The template reads <c>mail</c>.</summary>
public class SecurityPostureGuardEmailNotification() : EmailNotification(nameof(SecurityPostureGuardEmailNotification))
{
    public SecurityGuardMail Mail { get; set; }
}

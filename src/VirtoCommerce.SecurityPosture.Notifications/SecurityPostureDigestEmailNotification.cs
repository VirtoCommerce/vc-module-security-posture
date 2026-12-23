using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Notifications;

/// <summary>The daily digest (Medium findings, Protect statistics) and the weekly one (Observe statistics). The template reads <c>mail</c>.</summary>
public class SecurityPostureDigestEmailNotification() : EmailNotification(nameof(SecurityPostureDigestEmailNotification))
{
    public SecurityDigestMail Mail { get; set; }
}

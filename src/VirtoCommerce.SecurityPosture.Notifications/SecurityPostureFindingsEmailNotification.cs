using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Notifications;

/// <summary>New and regressed Critical and High findings of one assessment. The template reads <c>mail</c>.</summary>
public class SecurityPostureFindingsEmailNotification() : EmailNotification(nameof(SecurityPostureFindingsEmailNotification))
{
    public SecurityFindingsMail Mail { get; set; }
}

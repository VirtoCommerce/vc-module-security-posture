using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using VirtoCommerce.NotificationsModule.Core.Extensions;
using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.NotificationsModule.Core.Services;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Notifications;

/// <summary>Sends the module's emails through the Notifications module: one email per recipient, queued in the background.</summary>
public class NotificationsSecurityMailer(INotificationSearchService notifications, INotificationSender sender, ILogger<NotificationsSecurityMailer> logger)
    : ISecurityMailer
{
    public bool IsAvailable => true;

    public async Task<int> SendAsync(SecurityMail mail, IList<NotificationRecipient> recipients)
    {
        var sent = 0;
        foreach (var recipient in recipients)
        {
            // a fresh notification per recipient: each email is its own message in the notification feed
            var notification = await CreateAsync(mail);
            if (notification is null)
            {
                if (logger.IsEnabled(LogLevel.Information))
                {
                    logger.LogInformation("Security Posture: the {Kind} email is turned off in the Notifications module", mail.Kind);
                }
                return sent;
            }
            notification.To = recipient.Email;
            await sender.ScheduleSendNotificationAsync(notification);
            sent++;
        }
        return sent;
    }

    private async Task<EmailNotification> CreateAsync(SecurityMail mail)
    {
        EmailNotification notification = mail switch
        {
            SecurityFindingsMail findings => With(await notifications.GetNotificationAsync<SecurityPostureFindingsEmailNotification>(), n => n.Mail = findings),
            SecurityGuardMail guard => With(await notifications.GetNotificationAsync<SecurityPostureGuardEmailNotification>(), n => n.Mail = guard),
            SecurityDigestMail digest => With(await notifications.GetNotificationAsync<SecurityPostureDigestEmailNotification>(), n => n.Mail = digest),
            _ => throw new ArgumentOutOfRangeException(nameof(mail), mail?.GetType().Name, "Unknown security email"),
        };
        return notification is { IsActive: not false } ? notification : null;
    }

    private static T With<T>(T notification, Action<T> set) where T : EmailNotification
    {
        if (notification is not null)
        {
            set(notification);
        }
        return notification;
    }
}

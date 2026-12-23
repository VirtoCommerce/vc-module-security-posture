using System;
using System.IO;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.NotificationsModule.Core.Services;
using VirtoCommerce.NotificationsModule.TemplateLoader.FileSystem;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Notifications;

public static class NotificationsRegistration
{
    public static void Register(IServiceCollection services)
    {
        services.AddTransient<ISecurityMailer, NotificationsSecurityMailer>();
    }

    /// <summary>The three emails with their default templates (NotificationTemplates of the module folder); admins can edit them in Notifications.</summary>
    public static void RegisterTemplates(IServiceProvider serviceProvider, string moduleFolder)
    {
        var registrar = serviceProvider.GetRequiredService<INotificationRegistrar>();
        var templates = Path.Combine(moduleFolder, "NotificationTemplates");
        registrar.RegisterNotification<SecurityPostureFindingsEmailNotification>().WithTemplatesFromPath(templates);
        registrar.RegisterNotification<SecurityPostureGuardEmailNotification>().WithTemplatesFromPath(templates);
        registrar.RegisterNotification<SecurityPostureDigestEmailNotification>().WithTemplatesFromPath(templates);
    }
}

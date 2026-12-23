using System;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using NotificationSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Notifications;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>Where an email comes from: the back office link, and the environment the way the back office ribbon names it.</summary>
public class SecurityMailEnvironment(ISettingsManager settings, IConfiguration configuration, IHostEnvironment environment)
{
    public const string SecurityPath = "/apps/admin-shell/#/security-posture";

    public async Task ApplyAsync(SecurityMail mail)
    {
        var backoffice = await BackofficeAddressAsync();
        mail.Url = backoffice is null ? null : backoffice + SecurityPath;
        (mail.EnvironmentTheme, mail.EnvironmentTag) = SecurityEnvironment.Describe(
            configuration[NotificationSettings.EnvironmentBannerNameConfigKey],
            configuration[NotificationSettings.EnvironmentBannerThemeConfigKey],
            backoffice is null ? null : new Uri(backoffice).Host,
            environment.EnvironmentName);
    }

    /// <summary>The back office address: the server configuration first, then the setting; null without a valid one.</summary>
    private async Task<string> BackofficeAddressAsync()
    {
        var value = configuration[NotificationSettings.BackofficeUrlConfigKey];
        if (string.IsNullOrWhiteSpace(value))
        {
            value = await settings.GetValueAsync<string>(NotificationSettings.BackofficeUrl);
        }
        value = value?.Trim().TrimEnd('/');
        return Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "https" or "http" ? value : null;
    }
}

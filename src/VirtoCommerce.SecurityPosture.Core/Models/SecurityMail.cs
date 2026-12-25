using System;
using System.Globalization;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The content of one email, the same for every recipient. The links are built from SecurityPosture.Notifications.BackofficeUrl.</summary>
public abstract class SecurityMail
{
    public string Kind { get; set; }
    /// <summary>The back office's Security page; empty when no back office address is set.</summary>
    public string Url { get; set; }
    public DateTime CreatedDate { get; set; }
    /// <summary>A test email from the setup screen.</summary>
    public bool IsTest { get; set; }

    /// <summary>The environment's color, as the back office's environment ribbon picks it: prod, dev, test, staging, demo or default.</summary>
    public string EnvironmentTheme { get; set; }

    /// <summary>The ribbon's text plus the back office host: "Production · admin.eu-shop.com", or the banner's own name.</summary>
    public string EnvironmentTag { get; set; }

    public bool IsProduction => EnvironmentTheme == SecurityEnvironment.Prod;

    /// <summary>The templates can't format dates (the Notifications module's date filter returns its input): they get text.</summary>
    public static string FormatDate(DateTime value, bool withTime = true) =>
        value.ToString(withTime ? "d MMM yyyy, HH:mm 'UTC'" : "d MMM yyyy", CultureInfo.InvariantCulture);
}

using System;
using System.Linq;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>
/// Which environment sent an email, the way the back office's environment ribbon shows it (VirtoCommerce:PlatformUI:
/// EnvironmentBanner): its Name, else a label from its ThemePreset or from the host name, so the email and the back office
/// call the environment the same and color it the same.
/// </summary>
public static class SecurityEnvironment
{
    public const string Prod = "prod";
    public const string Dev = "dev";
    public const string Test = "test";
    public const string Staging = "staging";
    public const string Demo = "demo";
    public const string Default = "default";

    private static readonly string[] _themes = [Prod, Dev, Test, Staging, Demo, Default];

    /// <param name="bannerName">EnvironmentBanner:Name.</param>
    /// <param name="themePreset">EnvironmentBanner:ThemePreset.</param>
    /// <param name="host">The back office host; empty when no address is configured.</param>
    /// <param name="hostingEnvironment">ASPNETCORE_ENVIRONMENT: the theme when the name and the host don't tell it.</param>
    public static (string Theme, string Tag) Describe(string bannerName, string themePreset, string host, string hostingEnvironment)
    {
        bannerName = bannerName?.Trim();
        var preset = themePreset?.Trim().ToLowerInvariant();
        var theme = _themes.Contains(preset) ? preset : Detect($"{bannerName} {host}");
        // a production host without "prod" in it would be gray in the ribbon; an email from production must say so
        if (theme == Default)
        {
            theme = Detect(hostingEnvironment);
        }
        if (!string.IsNullOrEmpty(bannerName))
        {
            return (theme, bannerName);
        }
        var label = Label(theme) ?? host ?? hostingEnvironment;
        var tag = string.IsNullOrEmpty(host) || string.Equals(label, host, StringComparison.OrdinalIgnoreCase) ? label : $"{label} · {host}";
        return (theme, tag ?? string.Empty);
    }

    /// <summary>The ribbon's own rules (environment-banner.js, detectThemePreset).</summary>
    public static string Detect(string text)
    {
        var s = (text ?? string.Empty).ToLowerInvariant();
        if (s.Contains("prod"))
        {
            return Prod;
        }
        if (s.Contains("localhost") || System.Text.RegularExpressions.Regex.IsMatch(s, @"\b\d{1,3}(\.\d{1,3}){3}\b") || s.Contains("dev"))
        {
            return Dev;
        }
        if (s.Contains("qa") || s.Contains("test"))
        {
            return Test;
        }
        if (s.Contains("stage") || s.Contains("staging") || s.Contains("uat"))
        {
            return Staging;
        }
        return s.Contains("demo") ? Demo : Default;
    }

    private static string Label(string theme) => theme switch
    {
        Prod => "Production",
        Dev => "Development",
        Test => "QA",
        Staging => "UAT",
        Demo => "Demo",
        _ => null,
    };
}

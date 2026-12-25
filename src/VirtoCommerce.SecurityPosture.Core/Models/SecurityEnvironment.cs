using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>
/// Which environment sent an email, the way the back office's environment ribbon shows it (VirtoCommerce:PlatformUI:
/// EnvironmentBanner): its Name, else a label from its ThemePreset or from the host name, so the email and the back office
/// call the environment the same and color it the same.
/// </summary>
public static partial class SecurityEnvironment
{
    public const string Prod = "prod";
    public const string Dev = "dev";
    public const string Test = "test";
    public const string Staging = "staging";
    public const string Demo = "demo";
    public const string Default = "default";

    private static readonly string[] _themes = [Prod, Dev, Test, Staging, Demo, Default];

    /// <summary>The ribbon's rules in its order (environment-banner.js, detectThemePreset): the first theme whose words match wins.</summary>
    private static readonly (string Theme, string[] Words)[] _rules =
    [
        (Prod, ["prod"]),
        (Dev, ["localhost", "dev"]),
        (Test, ["qa", "test"]),
        (Staging, ["stage", "staging", "uat"]),
        (Demo, ["demo"]),
    ];

    /// <param name="bannerName">EnvironmentBanner:Name.</param>
    /// <param name="themePreset">EnvironmentBanner:ThemePreset.</param>
    /// <param name="host">The back office host; empty when no address is configured.</param>
    /// <param name="hostingEnvironment">ASPNETCORE_ENVIRONMENT: the theme when the name and the host don't tell it.</param>
    public static (string Theme, string Tag) Describe(string bannerName, string themePreset, string host, string hostingEnvironment)
    {
        bannerName = bannerName?.Trim();
        var theme = Theme(bannerName, themePreset, host, hostingEnvironment);
        return string.IsNullOrEmpty(bannerName) ? (theme, Tag(theme, host, hostingEnvironment)) : (theme, bannerName);
    }

    /// <summary>The ribbon's own rules (environment-banner.js, detectThemePreset).</summary>
    public static string Detect(string text)
    {
        var s = (text ?? string.Empty).ToLowerInvariant();
        if (IpAddress().IsMatch(s) && !s.Contains("prod"))
        {
            return Dev;
        }
        return _rules.FirstOrDefault(rule => rule.Words.Any(s.Contains)).Theme ?? Default;
    }

    private static string Theme(string bannerName, string themePreset, string host, string hostingEnvironment)
    {
        var preset = themePreset?.Trim().ToLowerInvariant();
        var theme = _themes.Contains(preset) ? preset : Detect($"{bannerName} {host}");
        // a production host without "prod" in it would be gray in the ribbon; an email from production must say so
        return theme == Default ? Detect(hostingEnvironment) : theme;
    }

    private static string Tag(string theme, string host, string hostingEnvironment)
    {
        var label = Label(theme) ?? host ?? hostingEnvironment ?? string.Empty;
        return string.IsNullOrEmpty(host) || string.Equals(label, host, StringComparison.OrdinalIgnoreCase) ? label : $"{label} · {host}";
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

    [GeneratedRegex(@"\b\d{1,3}(\.\d{1,3}){3}\b")]
    private static partial Regex IpAddress();
}

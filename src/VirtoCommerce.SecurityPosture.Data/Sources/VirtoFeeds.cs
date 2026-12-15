using System;
using Microsoft.Extensions.Configuration;

namespace VirtoCommerce.SecurityPosture.Data.Sources;

/// <summary>
/// Virto's two signed feeds, published from the private repository VirtoCommerce/vc-security-advisories to Azure Blob
/// Storage: the public feed (Virto's rule packs, open to everyone) and the private feed (Virto security advisories,
/// read by customers with their own SAS token). Every installation has both as system sources.
/// </summary>
public static class VirtoFeeds
{
    public const string PublicSourceId = "virto-public";
    public const string PrivateSourceId = "virto-private";
    public const string PublicSourceName = "Virto Commerce rules (public)";
    public const string PrivateSourceName = "Virto Commerce security advisories (customers)";

    /// <summary>The GitHub repository source earlier builds added; replaced by the two feeds on start.</summary>
    public const string LegacyAdvisoriesSourceId = "virto-advisories";

    public const string PublicUrlConfigKey = "SecurityPosture:Feeds:PublicUrl";
    public const string PrivateUrlConfigKey = "SecurityPosture:Feeds:PrivateUrl";
    public const string PrivateSasTokenConfigKey = "SecurityPosture:Feeds:PrivateSasToken";
    public const string TrustedKeyConfigKey = "SecurityPosture:Feeds:TrustedKey";

    // PLACEHOLDERS until the hosting is set up: the Virto domain of the public feed and the storage account of the private one.
    public const string DefaultPublicUrl = "https://security.virtocommerce.com/feeds/public/";
    public const string DefaultPrivateUrl = "https://vcsecurityfeeds.blob.core.windows.net/private/";

    /// <summary>
    /// The key the feeds are signed with: its key id (16 hex characters) or full fingerprint (SHA-256 of the public key
    /// PEM, 64 hex characters), as tools/build-feed.mjs prints it. Empty until the production key is generated: then any
    /// key the feed's root.json names is accepted (the feed is only as trusted as its HTTPS host).
    /// </summary>
    public const string DefaultTrustedKey = "";

    public static string PublicUrl(IConfiguration configuration) => Configured(configuration, PublicUrlConfigKey);

    public static string PrivateUrl(IConfiguration configuration) => Configured(configuration, PrivateUrlConfigKey);

    public static string PrivateSasToken(IConfiguration configuration) => Configured(configuration, PrivateSasTokenConfigKey);

    public static string TrustedKey(IConfiguration configuration) =>
        Configured(configuration, TrustedKeyConfigKey) ?? (string.IsNullOrEmpty(DefaultTrustedKey) ? null : DefaultTrustedKey);

    /// <summary>A configuration value, or null when it isn't set.</summary>
    private static string Configured(IConfiguration configuration, string key)
    {
        var value = configuration?[key];
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    /// <summary>
    /// Where a feed's files are read and the query string sent with each request. A token is a SAS: the query string
    /// (with or without the leading ?) or the whole SAS URL, whose address then replaces the location. A query string
    /// left in the location is used too, so a SAS URL pasted as the location still works.
    /// </summary>
    public static (string BaseUrl, string Query) Address(string location, string token)
    {
        var (baseUrl, query) = SplitQuery(location?.Trim() ?? string.Empty);
        var sas = token?.Trim();
        if (!string.IsNullOrEmpty(sas))
        {
            if (sas.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || sas.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                (baseUrl, query) = SplitQuery(sas);
            }
            else
            {
                query = sas.TrimStart('?');
            }
        }
        return (baseUrl.TrimEnd('/'), string.IsNullOrEmpty(query) ? null : query);
    }

    /// <summary>A URL without its query string, and the query string (without ?), or null.</summary>
    public static (string Url, string Query) SplitQuery(string url)
    {
        var at = url.IndexOf('?');
        return at < 0 ? (url, null) : (url[..at], url[(at + 1)..]);
    }

    public static bool IsHttp(string location) =>
        location?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true || location?.StartsWith("http://", StringComparison.OrdinalIgnoreCase) == true;
}

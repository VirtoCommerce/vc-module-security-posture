using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>A Stable release: its number and the platform version it ships (the latest hotfix build).</summary>
public sealed record StableRelease(int Number, Version Platform);

/// <summary>
/// Where the running platform stands against the Stable releases Virto publishes (vc-modules bundles/stable.json, the list
/// vc-build update reads). One item, "platform": its name is the update to recommend, such as "Stable 16 (3.1076.28)".
/// Without the list (offline, blocked) the area is empty and the release rules have nothing to check.
/// </summary>
public class PlatformReleaseFactProvider(IConfiguration configuration, IHttpClientFactory httpClientFactory, ILogger<PlatformReleaseFactProvider> logger) : IFactProvider
{
    /// <summary>The list of Stable releases; an air-gapped installation points it at a mirror.</summary>
    public const string SourceConfigKey = "SecurityPosture:StableReleasesUrl";
    public const string DefaultSource = "https://raw.githubusercontent.com/VirtoCommerce/vc-modules/master/bundles/stable.json";

    // the major version goes to the high 32 bits, the minor to the low ones, so one number orders the lines
    private const int MinorBits = 32;
    private static readonly TimeSpan CacheFor = TimeSpan.FromHours(12);
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static (string Source, DateTime Until, IList<StableRelease> Releases) _cache;

    public string Area => "platformRelease";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var releases = await GetReleasesAsync(cancellationToken);
        var current = PlatformVersion.CurrentVersion;
        if (releases.Count == 0 || current is null)
        {
            return new List<object>();
        }
        return new List<object> { Classify(new Version(current.Major, current.Minor, current.Patch), releases) };
    }

    /// <summary>
    /// Newer than the latest Stable: Edge, nothing to recommend. The platform version of a Stable: that Stable, maybe
    /// without its latest hotfix build. In between two Stables: an Edge build to replace with the nearest newer Stable.
    /// <c>behind</c> counts the Stable releases newer than the running one.
    /// </summary>
    public static IDictionary<string, object> Classify(Version current, IList<StableRelease> releases)
    {
        var ordered = releases.OrderBy(r => r.Number).ToList();
        var latest = ordered[^1];
        var line = ordered.LastOrDefault(r => SameLine(r.Platform, current));
        var newer = ordered.Where(r => Line(r.Platform) > Line(current)).ToList();
        var channel = Channel(line, newer.Count);
        // the update to recommend: the latest Stable, or the latest build of the running Stable when it is the latest
        var target = newer.Count > 0 ? latest : line ?? latest;
        return new Dictionary<string, object>
        {
            ["id"] = "platform",
            ["name"] = $"Stable {target.Number} ({target.Platform})",
            ["version"] = current.ToString(),
            ["channel"] = channel,
            ["stable"] = (long)(line?.Number ?? 0),
            ["latestStable"] = (long)latest.Number,
            ["latestStableVersion"] = latest.Platform.ToString(),
            ["nearestStable"] = (long)(newer.FirstOrDefault()?.Number ?? 0),
            ["behind"] = (long)newer.Count,
            ["latestBuild"] = line?.Platform.ToString() ?? "",
            ["missingHotfix"] = IsMissingHotfix(current, line, newer.Count),
        };
    }

    private static string Channel(StableRelease line, int newerCount)
    {
        if (line is not null)
        {
            return "stable";
        }
        return newerCount == 0 ? "edge" : "between";
    }

    // the latest Stable line, but not its latest hotfix build
    private static bool IsMissingHotfix(Version current, StableRelease line, int newerCount) =>
        line is not null && newerCount == 0 && current < line.Platform;

    private static long Line(Version v) => ((long)v.Major << MinorBits) | (uint)v.Minor;
    private static bool SameLine(Version a, Version b) => a.Major == b.Major && a.Minor == b.Minor;

    private async Task<IList<StableRelease>> GetReleasesAsync(CancellationToken cancellationToken)
    {
        var source = configuration[SourceConfigKey];
        if (string.IsNullOrWhiteSpace(source))
        {
            source = DefaultSource;
        }
        var cached = _cache;
        if (cached.Source == source && cached.Until > DateTime.UtcNow)
        {
            return cached.Releases;
        }
        await Gate.WaitAsync(cancellationToken);
        try
        {
            cached = _cache;
            if (cached.Source == source && cached.Until > DateTime.UtcNow)
            {
                return cached.Releases;
            }
            IList<StableRelease> releases;
            try
            {
                releases = await LoadAsync(source, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Couldn't read the Stable releases from {Source}", source);
                releases = [];
            }
            Remember(source, releases);
            return releases;
        }
        finally
        {
            Gate.Release();
        }
    }

    // the cache is shared by all instances, so only a static method writes it
    private static void Remember(string source, IList<StableRelease> releases)
    {
        // an empty answer is tried again sooner than a good one
        _cache = (source, DateTime.UtcNow + (releases.Count > 0 ? CacheFor : RetryAfter), releases);
    }

    private async Task<IList<StableRelease>> LoadAsync(string source, CancellationToken cancellationToken)
    {
        using var client = httpClientFactory.CreateClient("SecurityPosture.Releases");
        client.Timeout = RequestTimeout;
        using var index = JsonDocument.Parse(await client.GetStringAsync(source, cancellationToken));
        var bundles = index.RootElement.EnumerateObject()
            .Select(p => (Ok: int.TryParse(p.Name, NumberStyles.None, CultureInfo.InvariantCulture, out var n), Number: n, Url: p.Value.GetString()))
            .Where(x => x.Ok && Uri.TryCreate(x.Url, UriKind.Absolute, out _))
            .ToList();
        var tasks = bundles.Select(async b =>
        {
            using var bundle = JsonDocument.Parse(await client.GetStringAsync(b.Url, cancellationToken));
            return bundle.RootElement.TryGetProperty("PlatformVersion", out var pv) && Version.TryParse(pv.GetString(), out var version)
                ? new StableRelease(b.Number, version)
                : null;
        });
        return (await Task.WhenAll(tasks)).Where(r => r is not null).OrderBy(r => r.Number).ToList();
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Sources;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Active controls of every active pack; cached in the platform cache until a pack changes.</summary>
public partial class ControlRegistry(IServiceScopeFactory scopeFactory, IPlatformMemoryCache platformMemoryCache, ILogger<ControlRegistry> logger) : IControlRegistry
{
    public const string VirtoControlPrefix = "VC-";
    private const string CacheKey = "SecurityPosture:ActiveControls";

    /// <summary>
    /// Only Virto's own sources may define VC- controls and VC- guard rules: the built-in pack, a feed Virto runs (see
    /// <see cref="IsTrustedVirtoFeed"/>), or a GitHub repository of the VirtoCommerce organization. A pack from any other
    /// source that reuses a VC- id is skipped, so a person who can add sources can't replace Virto's control or guard rule.
    /// </summary>
    /// <param name="sourceRef">The source's Ref: a feed's pinned key, or a repository's branch or tag.</param>
    public static bool MayDefineVirtoControls(string id, string kind, string location, bool isSystem, string sourceRef) =>
        kind == nameof(RuleSourceKind.Builtin)
        || IsTrustedVirtoFeed(id, kind, isSystem, sourceRef)
        || IsVirtoRepository(kind, location, sourceRef);

    /// <summary>A branch or tag of a repository in the VirtoCommerce GitHub organization.</summary>
    private static bool IsVirtoRepository(string kind, string location, string reference) =>
        kind == nameof(RuleSourceKind.GitHubRepository)
        && location?.Trim().StartsWith("VirtoCommerce/", StringComparison.OrdinalIgnoreCase) == true
        && IsBranchOrTag(reference);

    /// <summary>
    /// A branch or tag of the repository (or none: the default branch). Not a commit id or a pull request ref: GitHub
    /// serves those for commits pushed to forks too, so they would pass someone else's content off as Virto's.
    /// </summary>
    public static bool IsBranchOrTag(string reference)
    {
        var value = reference?.Trim();
        return string.IsNullOrEmpty(value)
            || (!CommitId().IsMatch(value) && !value.Contains("pull/", StringComparison.OrdinalIgnoreCase));
    }

    [GeneratedRegex("^[0-9a-fA-F]{7,40}$")]
    private static partial Regex CommitId();

    /// <summary>
    /// A feed Virto runs, which no one can point elsewhere through the API: the system public feed (its address comes
    /// from the server configuration only), or a system feed pinned to a trusted key (the key comes from the server
    /// configuration only, and every file of the feed is verified against it). A feed a person added is never trusted:
    /// anyone who can add a source could sign a feed of their own.
    /// </summary>
    public static bool IsTrustedVirtoFeed(string id, string kind, bool isSystem, string pinnedKey) =>
        kind == nameof(RuleSourceKind.Feed) && isSystem
        && (string.Equals(id, VirtoFeeds.PublicSourceId, StringComparison.Ordinal) || !string.IsNullOrWhiteSpace(pinnedKey));

    public static bool IsVirtoControl(string controlId) =>
        controlId?.StartsWith(VirtoControlPrefix, StringComparison.OrdinalIgnoreCase) == true;

    public Task<IList<Control>> GetActiveControlsAsync() =>
        platformMemoryCache.GetOrCreateExclusiveAsync(CacheKey, async options =>
        {
            options.AddExpirationToken(ControlCacheRegion.CreateChangeToken());
            return await LoadAsync();
        });

    public async Task<Control> GetControlAsync(string controlId)
    {
        var controls = await GetActiveControlsAsync();
        return controls.FirstOrDefault(x => string.Equals(x.Id, controlId, StringComparison.OrdinalIgnoreCase));
    }

    public void Invalidate() => ControlCacheRegion.ExpireRegion();

    private async Task<IList<Control>> LoadAsync()
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityPostureDbContext>();
        var active = await db.RulePackVersions.AsNoTracking().Where(x => x.State == nameof(RulePackState.Active)).ToListAsync();
        var sources = await db.RuleSources.AsNoTracking().ToDictionaryAsync(x => x.Id, x => new SourceInfo(x.Id, x.Priority, x.Kind, x.Location, x.IsSystem, x.Ref));
        var controls = new Dictionary<string, (Control Control, int Priority)>(StringComparer.OrdinalIgnoreCase);
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var version in active)
        {
            try
            {
                AddPackControls(version, sources, controls, skipped);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Security Posture: active pack {PackId} {Version} can't be read", version.PackId, version.Version);
            }
        }
        // A skipped VC- control that no allowed source provides falls back to the pack built into the module, so Virto's
        // control keeps running (an active pack from a disallowed source supersedes the built-in version).
        if (skipped.Any(id => !controls.ContainsKey(id)))
        {
            AddBuiltinFallbacks(controls, skipped);
        }
        return controls.Values.Select(x => x.Control).OrderBy(x => x.Category).ThenBy(x => x.Id).ToList();
    }

    private sealed record SourceInfo(string Id, int Priority, string Kind, string Location, bool IsSystem, string Ref);

    /// <summary>Adds the controls of one active pack version; a control of a higher-priority source wins.</summary>
    private void AddPackControls(
        Models.RulePackVersionEntity version,
        Dictionary<string, SourceInfo> sources,
        Dictionary<string, (Control Control, int Priority)> controls,
        HashSet<string> skipped)
    {
        var pack = RulePackParser.Parse(version.Content);
        var (priority, mayDefineVirto) = DescribeSource(version.SourceId, sources);
        foreach (var control in pack.Controls)
        {
            if (IsVirtoControl(control.Id) && !mayDefineVirto)
            {
                logger.LogWarning("Security Posture: pack {PackId} {Version} from source {SourceId} defines {ControlId}; only Virto's own sources can define VC- controls, so it was skipped",
                    version.PackId, version.Version, version.SourceId, control.Id);
                skipped.Add(control.Id);
                continue;
            }
            control.SourceId = version.SourceId;
            if (!controls.TryGetValue(control.Id, out var existing) || existing.Priority < priority)
            {
                controls[control.Id] = (control, priority);
            }
        }
    }

    /// <summary>The priority of a pack's source, and whether the source may define VC- controls; a pack without a known source has neither.</summary>
    private static (int Priority, bool MayDefineVirto) DescribeSource(string sourceId, Dictionary<string, SourceInfo> sources)
    {
        var source = sourceId is not null && sources.TryGetValue(sourceId, out var s) ? s : null;
        var priority = source?.Priority ?? 0;
        var mayDefineVirto = source is not null && MayDefineVirtoControls(source.Id, source.Kind, source.Location, source.IsSystem, source.Ref);
        return (priority, mayDefineVirto);
    }

    /// <summary>Takes the skipped VC- controls that no allowed source provides from the pack built into the module.</summary>
    private void AddBuiltinFallbacks(Dictionary<string, (Control Control, int Priority)> controls, HashSet<string> skipped)
    {
        try
        {
            var builtin = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls
                .Where(c => skipped.Contains(c.Id) && !controls.ContainsKey(c.Id));
            foreach (var control in builtin)
            {
                control.SourceId = RuleSourceService.BuiltinSourceId;
                controls[control.Id] = (control, int.MinValue);
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Security Posture: the built-in rule pack can't be read");
        }
    }
}

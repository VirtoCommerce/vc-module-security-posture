using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Cache region of the active controls; expiring it reaches every node of a scaled-out platform.</summary>
public class ControlCacheRegion : CancellableCacheRegion<ControlCacheRegion>
{
}

/// <summary>Active controls of every active pack; cached in the platform cache until a pack changes.</summary>
public class ControlRegistry(IServiceScopeFactory scopeFactory, IPlatformMemoryCache platformMemoryCache, ILogger<ControlRegistry> logger) : IControlRegistry
{
    public const string VirtoControlPrefix = "VC-";
    private const string CacheKey = "SecurityPosture:ActiveControls";

    /// <summary>
    /// Only Virto's own sources may define VC- controls: the built-in pack, a signed feed, or a GitHub repository of the
    /// VirtoCommerce organization. An organization pack that reuses a VC- id is skipped, so it can't replace Virto's control.
    /// </summary>
    public static bool MayDefineVirtoControls(string kind, string location) =>
        kind == nameof(RuleSourceKind.Builtin)
        || kind == nameof(RuleSourceKind.Feed)
        || (kind == nameof(RuleSourceKind.GitHubRepository) && location?.Trim().StartsWith("VirtoCommerce/", StringComparison.OrdinalIgnoreCase) == true);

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
        var sources = await db.RuleSources.AsNoTracking().ToDictionaryAsync(x => x.Id, x => new { x.Priority, x.Kind, x.Location });
        var controls = new Dictionary<string, (Control Control, int Priority)>(StringComparer.OrdinalIgnoreCase);
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var version in active)
        {
            try
            {
                var pack = RulePackParser.Parse(version.Content);
                var source = version.SourceId is not null && sources.TryGetValue(version.SourceId, out var s) ? s : null;
                var priority = source?.Priority ?? 0;
                var mayDefineVirto = source is not null && MayDefineVirtoControls(source.Kind, source.Location);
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
            catch (Exception ex)
            {
                logger.LogError(ex, "Security Posture: active pack {PackId} {Version} can't be read", version.PackId, version.Version);
            }
        }
        // A skipped VC- control that no allowed source provides falls back to the pack built into the module, so Virto's
        // control keeps running (an active pack from a disallowed source supersedes the built-in version).
        if (skipped.Any(id => !controls.ContainsKey(id)))
        {
            try
            {
                foreach (var control in RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls
                    .Where(c => skipped.Contains(c.Id) && !controls.ContainsKey(c.Id)))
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
        return controls.Values.Select(x => x.Control).OrderBy(x => x.Category).ThenBy(x => x.Id).ToList();
    }
}

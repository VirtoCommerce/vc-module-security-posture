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
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

public interface IGuardRuleProvider
{
    /// <summary>The active guard rules, ordered by id: the built-in pack plus the `guards:` of active rule packs.</summary>
    Task<IList<GuardRule>> GetRulesAsync();
}

/// <summary>
/// Guard rules: the pack built into the module (vc-guard.yaml), plus the `guards:` sections of active rule pack versions.
/// A rule of an active pack replaces the built-in rule with the same id; only Virto's own sources may define VC- rules
/// (the same rule as for controls), and an active vc-guard version not newer than the built-in one is ignored.
/// Cached with the active controls: activating a pack expires both.
/// </summary>
public class GuardRuleProvider(IServiceScopeFactory scopeFactory, IPlatformMemoryCache platformMemoryCache, ILogger<GuardRuleProvider> logger)
    : IGuardRuleProvider
{
    private const string CacheKey = "SecurityPosture:GuardRules";

    private static readonly Lazy<IList<GuardRule>> _builtin = new(GuardRuleParser.ParseBuiltin);

    public Task<IList<GuardRule>> GetRulesAsync() =>
        platformMemoryCache.GetOrCreateExclusiveAsync(CacheKey, async options =>
        {
            options.AddExpirationToken(ControlCacheRegion.CreateChangeToken());
            return await LoadAsync();
        });

    private async Task<IList<GuardRule>> LoadAsync()
    {
        var rules = new Dictionary<string, GuardRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in _builtin.Value)
        {
            rules[rule.Id] = Copy(rule);
        }
        var builtinVersion = _builtin.Value.FirstOrDefault()?.PackVersion;

        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityPostureDbContext>();
        var active = await db.RulePackVersions.AsNoTracking().Where(x => x.State == nameof(RulePackState.Active)).ToListAsync();
        var sources = await db.RuleSources.AsNoTracking().ToDictionaryAsync(x => x.Id, x => (x.Kind, x.Location));
        foreach (var version in active.Where(v => !IsOlderBuiltin(v.PackId, v.Version, builtinVersion)))
        {
            try
            {
                var mayDefineVirto = version.SourceId is not null && sources.TryGetValue(version.SourceId, out var source)
                    && ControlRegistry.MayDefineVirtoControls(source.Kind, source.Location);
                AddPackRules(version.PackId, version.Version, GuardRuleParser.Parse(version.Content), mayDefineVirto, rules);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Security Guard: guard rules of the active pack {PackId} {Version} can't be read", version.PackId, version.Version);
            }
        }
        return rules.Values.OrderBy(x => x.Id, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool IsOlderBuiltin(string packId, string version, string builtinVersion) =>
        string.Equals(packId, GuardRuleParser.BuiltinPackId, StringComparison.OrdinalIgnoreCase)
        && RulePackParser.CompareVersions(version, builtinVersion) <= 0;

    private void AddPackRules(string packId, string version, IList<GuardRule> packRules, bool mayDefineVirto, Dictionary<string, GuardRule> rules)
    {
        foreach (var rule in packRules)
        {
            if (ControlRegistry.IsVirtoControl(rule.Id) && !mayDefineVirto)
            {
                logger.LogWarning("Security Guard: pack {PackId} {Version} defines {RuleId}; only Virto's own sources can define VC- rules, so it was skipped",
                    packId, version, rule.Id);
                continue;
            }
            rules[rule.Id] = rule;
        }
    }

    // the cached built-in rules are shared; callers get their own copies
    private static GuardRule Copy(GuardRule rule) => new()
    {
        Id = rule.Id, Title = rule.Title, Description = rule.Description, On = rule.On, When = rule.When, Severity = rule.Severity,
        Actions = new Dictionary<string, GuardAction>(rule.Actions), PackId = rule.PackId, PackVersion = rule.PackVersion,
    };
}

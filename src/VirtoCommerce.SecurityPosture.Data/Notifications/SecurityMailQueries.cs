using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Guard;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>What the security emails report: findings opened or regressed in a period, and the guard's statistics.</summary>
public class SecurityMailQueries(SecurityPostureDbContext db, IGuardRuleProvider guardRules, ISettingsManager settings, IConfiguration configuration)
{
    private const int TopCount = 5;
    private const string Opened = "Opened";
    private const string Regressed = "Regressed";

    /// <summary>Findings opened or regressed in the period that are still open, most severe first.</summary>
    public async Task<IList<NotificationFinding>> NewFindingsAsync(DateTime from, DateTime to, Func<FindingEntity, bool> severity)
    {
        var ids = await db.FindingEvents.AsNoTracking()
            .Where(e => e.CreatedDate >= from && e.CreatedDate <= to && (e.Type == Opened || e.Type == Regressed))
            .Select(e => e.FindingId)
            .Distinct()
            .ToListAsync();
        if (ids.Count == 0)
        {
            return [];
        }
        var open = new[] { nameof(FindingState.Open), nameof(FindingState.Regressed) };
        var entities = await db.Findings.AsNoTracking().Where(f => ids.Contains(f.Id) && open.Contains(f.State)).ToListAsync();
        return entities
            .Where(severity)
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Exploited)
            .ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)
            .Select(ToNotificationFinding)
            .ToList();
    }

    /// <summary>What the guard decided in the period, in the mode it ran in.</summary>
    public async Task<SecurityGuardStatistics> GuardStatisticsAsync(DateTime from, DateTime to, GuardMode mode)
    {
        // the guard's own changes (mode, operators, access) have no rule: they aren't decisions
        var events = await db.GuardEvents.AsNoTracking()
            .Where(e => e.CreatedDate >= from && e.CreatedDate <= to && e.RuleId != null && e.Level == (int)mode)
            .Select(e => new GuardEventRow(e.Action, e.RuleId, e.RuleTitle, e.Actor, e.Client, e.Reason, e.AfterTheFact))
            .ToListAsync();
        return mode == GuardMode.Protect ? ProtectStatistics(events) : await ObserveStatisticsAsync(events);
    }

    private static SecurityGuardStatistics ProtectStatistics(List<GuardEventRow> events)
    {
        var blocked = events.Where(e => e.Action == nameof(GuardAction.Block)).ToList();
        return new SecurityGuardStatistics
        {
            Watched = events.Count,
            Blocked = blocked.Count,
            AllowedForOperators = events.Count(e => e.Reason == GuardService.ReasonPermanentOperator),
            AllowedByEmergencyAccess = events.Count(e => StartsWithWord(e.Reason, GuardService.ReasonEmergencyAccess)),
            AllowedByAccess = events.Count(e => StartsWithWord(e.Reason, GuardService.ReasonAccess)),
            AllowedForTrustedClients = events.Count(e => e.Reason == GuardService.ReasonTrustedClient),
            TopRules = Top(blocked.Select(e => e.RuleTitle ?? e.RuleId)),
            TopActors = Top(blocked.Select(e => e.Actor)),
        };
    }

    /// <summary>Observe stops nothing: what Protect would have stopped (rules that need an operator, before the fact).</summary>
    private async Task<SecurityGuardStatistics> ObserveStatisticsAsync(List<GuardEventRow> events)
    {
        var needOperator = (await guardRules.GetRulesAsync())
            .Where(r => r.Protect == GuardProtect.Access)
            .Select(r => r.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        // permanent operators and trusted integrations would have been let through
        var guard = await new GuardSettingsStore(settings, configuration).ReadAsync();
        var wouldStop = events
            .Where(e => !e.AfterTheFact && needOperator.Contains(e.RuleId) && !guard.IsOperator(e.Actor) && !guard.IsTrustedClient(e.Client))
            .ToList();
        return new SecurityGuardStatistics
        {
            Watched = events.Count,
            WouldStop = wouldStop.Count,
            TopRules = Top(wouldStop.Select(e => e.RuleTitle ?? e.RuleId)),
            TopActors = Top(wouldStop.Select(e => e.Actor)),
        };
    }

    private static NotificationFinding ToNotificationFinding(FindingEntity f) => new()
    {
        Id = f.Id,
        ControlId = f.ControlId,
        Title = f.Title,
        Severity = ((Severity)f.Severity).ToString(),
        AssetName = f.AssetName,
        Regressed = f.State == nameof(FindingState.Regressed),
        Exploited = f.Exploited,
        DueDate = f.DueDate,
    };

    // "access GR-0012" is temporary access, "emergency access GR-0013" emergency access
    private static bool StartsWithWord(string reason, string word) =>
        reason?.StartsWith(word + " ", StringComparison.Ordinal) == true;

    private static List<NotificationCount> Top(IEnumerable<string> names) => names
        .Where(n => !string.IsNullOrEmpty(n))
        .GroupBy(n => n, StringComparer.OrdinalIgnoreCase)
        .Select(g => new NotificationCount { Name = g.Key, Count = g.Count() })
        .OrderByDescending(c => c.Count)
        .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
        .Take(TopCount)
        .ToList();

    private sealed record GuardEventRow(string Action, string RuleId, string RuleTitle, string Actor, string Client, string Reason, bool AfterTheFact);
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using GeneralSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.General;
using GuardSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Guard;
using NotificationSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Notifications;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>
/// The module's emails. New Critical and High findings go out after the assessment that found them; Medium ones wait for
/// the daily digest. The guard emails a block (once per rule and person in <see cref="BlockThrottle"/>), emergency access
/// and requests that wait for an approver at once; its statistics come in the daily digest in Protect and in the weekly one
/// in Observe. Nothing is sent without the Notifications module, with the setting off, or when there is nothing to say.
/// </summary>
public class SecurityNotifier(
    SecurityPostureDbContext db,
    INotificationRecipientService recipients,
    ISecurityMailer mailer,
    ISettingsManager settings,
    IGuardRuleProvider guardRules,
    ISecurityPostureClock clock,
    IHostEnvironment environment,
    IConfiguration configuration,
    ILogger<SecurityNotifier> logger) : ISecurityNotifier
{
    public static readonly TimeSpan BlockThrottle = TimeSpan.FromMinutes(15);
    private const int TopCount = 5;
    private const int MaxFindingsInMail = 50;
    private const string Opened = "Opened";
    private const string Regressed = "Regressed";

    // per process: a restart may send one block or one request email twice, never lose one
    private static readonly ConcurrentDictionary<string, DateTime> _sent = new(StringComparer.OrdinalIgnoreCase);

    public async Task NotifyAssessmentAsync(Assessment assessment)
    {
        if (assessment is null || assessment.State is not (AssessmentState.Completed or AssessmentState.CompletedWithErrors) || !await CanSendAsync())
        {
            return;
        }

        var minSeverity = await MinSeverityAsync();
        // Critical and High at once; Medium waits for the daily digest
        var lowest = (Severity)Math.Max((int)Severity.High, (int)minSeverity);
        var from = assessment.StartedDate ?? assessment.CreatedDate;
        var to = assessment.CompletedDate ?? clock.UtcNow;
        var findings = await NewFindingsAsync(from, to, f => f.Severity >= (int)lowest);
        if (findings.Count == 0)
        {
            return;
        }

        var mail = new SecurityFindingsMail
        {
            Kind = SecurityMailKinds.Findings,
            Score = assessment.Score,
            ScoreTarget = await settings.GetValueAsync<int>(GeneralSettings.ScoreTarget),
            Critical = findings.Count(f => f.Severity == nameof(Severity.Critical)),
            High = findings.Count(f => f.Severity == nameof(Severity.High)),
            Findings = findings.Take(MaxFindingsInMail).ToList(),
        };
        await SendAsync(mail, NotificationAudience.Officers);
    }

    public async Task NotifyGuardDecisionAsync(GuardEvent guardEvent)
    {
        if (guardEvent is not { Action: GuardAction.Block, Mode: GuardMode.Protect } || !await CanSendAsync())
        {
            return;
        }
        if (!FirstIn($"block|{guardEvent.RuleId}|{guardEvent.Actor}", BlockThrottle))
        {
            return;
        }

        await SendAsync(new SecurityGuardMail
        {
            Kind = SecurityMailKinds.GuardBlocked,
            RuleTitle = guardEvent.RuleTitle,
            Summary = guardEvent.Summary,
            Actor = guardEvent.Actor,
            TargetName = guardEvent.TargetName,
            ThrottleMinutes = (int)BlockThrottle.TotalMinutes,
        }, NotificationAudience.OfficersAndApprovers);
    }

    public async Task NotifyGuardRequestAsync(GuardRequest request)
    {
        var kind = MailKindOf(request);
        if (kind is null || !FirstIn($"request|{request.Id}|{request.State}", TimeSpan.FromDays(2)) || !await CanSendAsync())
        {
            return;
        }

        var mail = new SecurityGuardMail
        {
            Kind = kind,
            RuleTitle = request.RuleTitle,
            Summary = request.Summary,
            Actor = request.RequestedBy,
            TargetName = request.TargetName,
            RequestNumber = request.Number,
            Hours = request.New is not null && request.New.TryGetValue(GuardRequestKeys.Hours, out var hours) && int.TryParse(hours?.ToString(), out var h) ? h : null,
            ExpiresDate = request.ExpiresDate,
        };
        if (kind == SecurityMailKinds.GuardEmergencyAccess)
        {
            await SendAsync(mail, NotificationAudience.OfficersAndApprovers);
            return;
        }
        // waiting for an approver: only the people who can approve it, never the one who asked
        await SendAsync(mail, NotificationAudience.Approvers, exceptUserName: request.RequestedBy, includeAdditional: false);
    }

    public static string MailKindOf(GuardRequest request)
    {
        if (request is null)
        {
            return null;
        }
        // the map comes back from JSON: true may be a bool or a JsonElement
        var emergency = request.New is not null && request.New.TryGetValue(GuardRequestKeys.Emergency, out var value)
            && string.Equals(value?.ToString(), bool.TrueString, StringComparison.OrdinalIgnoreCase);
        return (request.Kind, request.State) switch
        {
            (GuardRequestKinds.Access, GuardRequestState.Pending) => SecurityMailKinds.GuardAccessRequested,
            (GuardRequestKinds.LowerMode, GuardRequestState.Pending) => SecurityMailKinds.GuardLeaveProtectRequested,
            (GuardRequestKinds.Access, GuardRequestState.Approved) when emergency => SecurityMailKinds.GuardEmergencyAccess,
            _ => null,
        };
    }

    public async Task<int> SendDailyDigestAsync(DateTime now)
    {
        if (!await CanSendAsync())
        {
            return 0;
        }
        var from = now.AddDays(-1);
        var minSeverity = await MinSeverityAsync();
        var findings = minSeverity <= Severity.Medium
            ? await NewFindingsAsync(from, now, f => f.Severity == (int)Severity.Medium)
            : [];
        var mode = await GuardModeAsync();
        var guard = mode == GuardMode.Protect ? await GuardStatisticsAsync(from, now, mode) : null;
        if (findings.Count == 0 && (guard is null || guard.IsEmpty))
        {
            return 0;
        }

        return await SendAsync(new SecurityDigestMail
        {
            Kind = SecurityMailKinds.DailyDigest,
            Mode = mode.ToString(),
            FromDate = from,
            ToDate = now,
            Findings = findings.Take(MaxFindingsInMail).ToList(),
            Guard = guard is { IsEmpty: false } ? guard : null,
        }, NotificationAudience.OfficersAndApprovers);
    }

    public async Task<int> SendWeeklyDigestAsync(DateTime now)
    {
        if (!await CanSendAsync() || await GuardModeAsync() != GuardMode.Observe)
        {
            return 0;
        }
        var from = now.AddDays(-7);
        var guard = await GuardStatisticsAsync(from, now, GuardMode.Observe);
        if (guard.IsEmpty)
        {
            return 0;
        }

        return await SendAsync(new SecurityDigestMail
        {
            Kind = SecurityMailKinds.WeeklyDigest,
            Mode = nameof(GuardMode.Observe),
            FromDate = from,
            ToDate = now,
            Guard = guard,
        }, NotificationAudience.OfficersAndApprovers);
    }

    public async Task<int> SendTestAsync()
    {
        if (!mailer.IsAvailable)
        {
            return 0;
        }
        var mail = new SecurityFindingsMail
        {
            Kind = SecurityMailKinds.Findings,
            IsTest = true,
            Score = 72,
            ScoreTarget = await settings.GetValueAsync<int>(GeneralSettings.ScoreTarget),
            Critical = 1,
            High = 1,
            Findings =
            [
                new NotificationFinding { ControlId = "VC-TEST-001", Title = "Example: an administrator account without two-factor sign-in", Severity = nameof(Severity.Critical), AssetName = "admin" },
                new NotificationFinding { ControlId = "VC-TEST-002", Title = "Example: an API key older than 90 days", Severity = nameof(Severity.High), AssetName = "ERP integration" },
            ],
        };
        // a test goes to everyone who would receive any of the emails, the setting's switch aside
        return await SendCoreAsync(mail, NotificationAudience.OfficersAndApprovers, null, true);
    }

    // ---------- findings ----------

    private async Task<IList<NotificationFinding>> NewFindingsAsync(DateTime from, DateTime to, Func<Models.FindingEntity, bool> severity)
    {
        var ids = await db.FindingEvents
            .Where(e => e.CreatedDate >= from && e.CreatedDate <= to && (e.Type == Opened || e.Type == Regressed))
            .Select(e => e.FindingId)
            .Distinct()
            .ToListAsync();
        if (ids.Count == 0)
        {
            return [];
        }
        var open = new[] { nameof(FindingState.Open), nameof(FindingState.Regressed) };
        var entities = await db.Findings.Where(f => ids.Contains(f.Id) && open.Contains(f.State)).ToListAsync();
        return entities
            .Where(severity)
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Exploited)
            .ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)
            .Select(f => new NotificationFinding
            {
                Id = f.Id,
                ControlId = f.ControlId,
                Title = f.Title,
                Severity = ((Severity)f.Severity).ToString(),
                AssetName = f.AssetName,
                Regressed = f.State == nameof(FindingState.Regressed),
                Exploited = f.Exploited,
                DueDate = f.DueDate,
            })
            .ToList();
    }

    // ---------- guard statistics ----------

    public async Task<SecurityGuardStatistics> GuardStatisticsAsync(DateTime from, DateTime to, GuardMode mode)
    {
        // the guard's own changes (mode, operators, access) have no rule: they aren't decisions
        var events = await db.GuardEvents
            .Where(e => e.CreatedDate >= from && e.CreatedDate <= to && e.RuleId != null && e.Level == (int)mode)
            .Select(e => new { e.Action, e.RuleId, e.RuleTitle, e.Actor, e.Client, e.Reason, e.AfterTheFact })
            .ToListAsync();

        var statistics = new SecurityGuardStatistics { Watched = events.Count };
        if (mode == GuardMode.Protect)
        {
            var blocked = events.Where(e => e.Action == nameof(GuardAction.Block)).ToList();
            statistics.Blocked = blocked.Count;
            statistics.AllowedForOperators = events.Count(e => e.Reason == GuardService.ReasonPermanentOperator);
            statistics.AllowedByEmergencyAccess = events.Count(e => e.Reason?.StartsWith(GuardService.ReasonEmergencyAccess + " ", StringComparison.Ordinal) == true);
            statistics.AllowedByAccess = events.Count(e => e.Reason?.StartsWith(GuardService.ReasonAccess + " ", StringComparison.Ordinal) == true);
            statistics.AllowedForTrustedClients = events.Count(e => e.Reason == GuardService.ReasonTrustedClient);
            statistics.TopRules = Top(blocked.Select(e => e.RuleTitle ?? e.RuleId));
            statistics.TopActors = Top(blocked.Select(e => e.Actor));
            return statistics;
        }

        // Observe stops nothing: count what Protect would have stopped (rules that need an operator, before the fact)
        var needOperator = (await guardRules.GetRulesAsync())
            .Where(r => r.Protect == GuardProtect.Access)
            .Select(r => r.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        // permanent operators and trusted integrations would have been let through
        var guard = await new GuardSettingsStore(settings, configuration).ReadAsync();
        var wouldStop = events
            .Where(e => !e.AfterTheFact && needOperator.Contains(e.RuleId) && !guard.IsOperator(e.Actor) && !guard.IsTrustedClient(e.Client))
            .ToList();
        statistics.WouldStop = wouldStop.Count;
        statistics.TopRules = Top(wouldStop.Select(e => e.RuleTitle ?? e.RuleId));
        statistics.TopActors = Top(wouldStop.Select(e => e.Actor));
        return statistics;
    }

    private static List<NotificationCount> Top(IEnumerable<string> names) => names
        .Where(n => !string.IsNullOrEmpty(n))
        .GroupBy(n => n, StringComparer.OrdinalIgnoreCase)
        .Select(g => new NotificationCount { Name = g.Key, Count = g.Count() })
        .OrderByDescending(c => c.Count)
        .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
        .Take(TopCount)
        .ToList();

    // ---------- sending ----------

    private Task<int> SendAsync(SecurityMail mail, NotificationAudience audience, string exceptUserName = null, bool includeAdditional = true) =>
        SendCoreAsync(mail, audience, exceptUserName, includeAdditional);

    private async Task<int> SendCoreAsync(SecurityMail mail, NotificationAudience audience, string exceptUserName, bool includeAdditional)
    {
        mail.CreatedDate = clock.UtcNow;
        var backoffice = await BackofficeAddressAsync();
        mail.Url = backoffice is null ? null : $"{backoffice}/apps/admin-shell/#/security-posture";
        (mail.EnvironmentTheme, mail.EnvironmentTag) = SecurityEnvironment.Describe(
            configuration[NotificationSettings.EnvironmentBannerNameConfigKey],
            configuration[NotificationSettings.EnvironmentBannerThemeConfigKey],
            backoffice is null ? null : new Uri(backoffice).Host,
            environment.EnvironmentName);
        var to = await recipients.GetRecipientsAsync(audience, exceptUserName, includeAdditional);
        if (to.Count == 0)
        {
            logger.LogWarning("Security Posture: no one to send the {Kind} email to; give someone a security role or add an address in the settings", mail.Kind);
            return 0;
        }
        return await mailer.SendAsync(mail, to);
    }

    private async Task<bool> CanSendAsync() =>
        mailer.IsAvailable && await settings.GetValueAsync<bool>(NotificationSettings.Enabled);

    private async Task<Severity> MinSeverityAsync()
    {
        var value = await settings.GetValueAsync<string>(NotificationSettings.MinSeverity);
        return Enum.TryParse<Severity>(value, true, out var severity) && severity >= Severity.Medium ? severity : Severity.Medium;
    }

    private async Task<GuardMode> GuardModeAsync()
    {
        var value = await settings.GetValueAsync<string>(GuardSettings.Mode);
        return Enum.TryParse<GuardMode>(value, true, out var mode) ? mode : GuardMode.Observe;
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
        if (string.IsNullOrEmpty(value) || !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
        {
            return null;
        }
        return value;
    }

    /// <summary>True the first time a key is seen within the period; remembers it until then.</summary>
    private bool FirstIn(string key, TimeSpan period)
    {
        var now = clock.UtcNow;
        foreach (var old in _sent.Where(x => now - x.Value > TimeSpan.FromDays(2)).Select(x => x.Key).ToList())
        {
            _sent.TryRemove(old, out _);
        }
        var first = true;
        _sent.AddOrUpdate(key, now, (_, last) =>
        {
            if (now - last < period)
            {
                first = false;
                return last;
            }
            return now;
        });
        return first;
    }

    /// <summary>For tests: forget what was sent.</summary>
    public static void ResetSent() => _sent.Clear();
}

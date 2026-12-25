using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class PostureSummaryService(
    SecurityPostureDbContext db,
    IControlRegistry controlRegistry,
    IEmulatorService emulator,
    IProfileService profileService,
    ISettingsManager settingsManager,
    IWebHostEnvironment environment,
    ISecurityPostureClock clock) : IPostureSummaryService
{
    private static readonly string[] _openStates =
    [
        nameof(FindingState.Open), nameof(FindingState.InProgress), nameof(FindingState.FixProposed),
        nameof(FindingState.Fixed), nameof(FindingState.Regressed),
    ];

    /// <summary>Most recent completed assessments the summary reads (score trend and the week-ago score).</summary>
    private const int RecentAssessmentCount = 60;

    /// <summary>The score delta compares with the assessment of this many days ago.</summary>
    private const int ScoreDeltaDays = 7;

    /// <summary>Findings resolved within this many days make the mean time to resolve.</summary>
    private const int MeanTimeToResolveDays = 90;

    /// <summary>Score of a category the latest assessment didn't score.</summary>
    private const int PerfectCategoryScore = 100;

    private const int TopActionCount = 6;

    private const int TrendDays = 30;

    /// <summary>Approved risk acceptances that expire within this many days count as expiring.</summary>
    private const int ExpiringExceptionDays = 14;

    private const string StatusPassing = "Passing";
    private const string StatusFailing = "Failing";
    private const string StatusAccepted = "Accepted";

    public static readonly IReadOnlyDictionary<string, string> FrameworkTitles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["pci-dss-4.0.1"] = "PCI DSS 4.0.1",
        ["owasp-asvs-5.0"] = "OWASP ASVS 5.0",
        ["owasp-api-2023"] = "OWASP API Security Top 10 (2023)",
        ["cis-v8"] = "CIS Controls v8",
        ["iso-27001-2022"] = "ISO/IEC 27001:2022",
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    public int GetPoints(Severity severity) => ScoreCalculator.Points(severity);

    public async Task<PostureSummary> GetSummaryAsync()
    {
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var now = clock.UtcNow;
        var completed = new[] { nameof(AssessmentState.Completed), nameof(AssessmentState.CompletedWithErrors) };
        var recent = await db.Assessments.AsNoTracking()
            .Where(x => x.ScenarioId == scenarioId && completed.Contains(x.State))
            .OrderByDescending(x => x.CreatedDate).Take(RecentAssessmentCount)
            .Select(x => new AssessmentRow
            {
                Id = x.Id, CreatedDate = x.CreatedDate, Score = x.Score, ScoreByCategoryJson = x.ScoreByCategoryJson, Passed = x.Passed,
                Failed = x.Failed, Trigger = x.Trigger, State = x.State, CompletedDate = x.CompletedDate, OpenedFindings = x.OpenedFindings,
                ResolvedFindings = x.ResolvedFindings, RegressedFindings = x.RegressedFindings,
            })
            .ToListAsync();
        var latest = recent.FirstOrDefault();
        var weekAgo = recent.FirstOrDefault(x => x.CreatedDate <= now.AddDays(-ScoreDeltaDays)) ?? recent.LastOrDefault();

        var findings = await db.Findings.AsNoTracking().Where(x => x.ScenarioId == scenarioId).ToListAsync();
        var open = findings.Where(x => _openStates.Contains(x.State)).Select(x => x.ToModel(new Finding())).ToList();
        var resolved = findings.Where(x => x.ResolvedDate.HasValue && x.ResolvedDate > now.AddDays(-MeanTimeToResolveDays)).ToList();
        var controls = await controlRegistry.GetActiveControlsAsync();
        // Creates the default profile when there is none yet; assessments are scored with it.
        var profile = await profileService.GetDefaultAsync();
        var target = Convert.ToInt32(await settingsManager.GetValueAsync<int>(ModuleConstants.Settings.General.ScoreTarget));

        var summary = new PostureSummary
        {
            Target = target,
            Environment = environment.EnvironmentName,
            ScenarioId = scenarioId,
            OpenTotal = open.Count,
            Regressed = open.Count(x => x.State == FindingState.Regressed),
            PastDue = open.Count(x => x.IsPastDue),
            MeanHoursToResolve = GetMeanHoursToResolve(resolved),
        };
        FillFromLatestAssessment(summary, latest, weekAgo);
        foreach (var s in Enum.GetValues<Severity>())
        {
            summary.OpenBySeverity[s.ToString()] = open.Count(x => x.Severity == s);
        }

        AddCategoryScores(summary.Categories, latest, controls, open);
        summary.ScoreBreakdown = await GetScoreBreakdownAsync(latest, controls, profile, findings);
        summary.TopActions = GetTopActions(open);

        summary.Trend = recent
            .GroupBy(x => x.CreatedDate.Date)
            .Select(g => new TrendPoint { Date = g.Key, Score = g.First().Score })
            .OrderBy(x => x.Date).TakeLast(TrendDays).ToList();

        await FillPendingCountsAsync(summary, now);
        summary.Frameworks = await GetCoverageAsync();
        return summary;
    }

    /// <summary>The score of the latest assessment explained, with what accepted risks hold back; null before the first assessment.</summary>
    private async Task<ScoreBreakdown> GetScoreBreakdownAsync(AssessmentRow latest, IList<Control> controls, Profile profile, List<FindingEntity> findings)
    {
        if (latest is null)
        {
            return null;
        }
        var resultsJson = await db.Assessments.AsNoTracking().Where(x => x.Id == latest.Id).Select(x => x.ResultsJson).FirstOrDefaultAsync();
        var results = resultsJson is null ? [] : Json.Read<List<CheckResult>>(resultsJson);

        var unresolved = findings.Where(x => x.State != nameof(FindingState.Resolved)).ToList();
        var acceptedOnly = unresolved.GroupBy(x => x.ControlId, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.All(x => x.State == nameof(FindingState.RiskAccepted)))
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var breakdown = ScoreCalculator.Explain(results, controls, profile, acceptedOnly);

        var acceptedIds = unresolved.Where(x => acceptedOnly.Contains(x.ControlId)).Select(x => x.Id).ToList();
        breakdown.AcceptedRisks = acceptedIds.Count;
        breakdown.NextAcceptanceExpiry = acceptedIds.Count == 0 ? null : await db.RiskAcceptances
            .Where(x => x.State == nameof(RiskAcceptanceState.Approved) && acceptedIds.Contains(x.FindingId))
            .MinAsync(x => (DateTime?)x.ExpiresDate);
        return breakdown;
    }

    /// <summary>What waits for someone: changes and risk acceptances to decide, exceptions about to expire, staged rule updates.</summary>
    private async Task FillPendingCountsAsync(PostureSummary summary, DateTime now)
    {
        summary.PendingChanges = await db.ChangeRequests.CountAsync(x => x.State == nameof(ChangeState.PendingApproval));
        summary.PendingRiskAcceptances = await db.RiskAcceptances.CountAsync(x => x.State == nameof(RiskAcceptanceState.Pending));
        var soon = now.AddDays(ExpiringExceptionDays);
        summary.ExpiringExceptions = await db.RiskAcceptances.CountAsync(x => x.State == nameof(RiskAcceptanceState.Approved) && x.ExpiresDate < soon);
        summary.RuleUpdatesWaiting = await db.RulePackVersions.CountAsync(x => x.State == nameof(RulePackState.Staged));
    }

    private static void FillFromLatestAssessment(PostureSummary summary, AssessmentRow latest, AssessmentRow weekAgo)
    {
        summary.Score = latest?.Score ?? 0;
        summary.ScoreDelta = GetScoreDelta(latest, weekAgo);
        summary.LastAssessment = ToAssessment(latest);
        summary.ControlsPassing = latest?.Passed ?? 0;
        summary.ControlsEvaluated = (latest?.Passed ?? 0) + (latest?.Failed ?? 0);
    }

    /// <summary>The columns of a completed assessment the summary reads.</summary>
    private sealed class AssessmentRow
    {
        public string Id { get; init; }
        public DateTime CreatedDate { get; init; }
        public int Score { get; init; }
        public string ScoreByCategoryJson { get; init; }
        public int Passed { get; init; }
        public int Failed { get; init; }
        public string Trigger { get; init; }
        public string State { get; init; }
        public DateTime? CompletedDate { get; init; }
        public int OpenedFindings { get; init; }
        public int ResolvedFindings { get; init; }
        public int RegressedFindings { get; init; }
    }

    private static int GetScoreDelta(AssessmentRow latest, AssessmentRow weekAgo) =>
        latest is null || weekAgo is null ? 0 : latest.Score - weekAgo.Score;

    private static double? GetMeanHoursToResolve(List<FindingEntity> resolved) =>
        resolved.Count == 0 ? null : Math.Round(resolved.Average(x => (x.ResolvedDate.Value - x.FirstSeenDate).TotalHours), 1);

    private static Assessment ToAssessment(AssessmentRow latest) => latest is null ? null : new Assessment
    {
        Id = latest.Id, CreatedDate = latest.CreatedDate, Score = latest.Score, Passed = latest.Passed, Failed = latest.Failed,
        Trigger = latest.Trigger, State = Enum.Parse<AssessmentState>(latest.State), CompletedDate = latest.CompletedDate,
        OpenedFindings = latest.OpenedFindings, ResolvedFindings = latest.ResolvedFindings, RegressedFindings = latest.RegressedFindings,
    };

    private static void AddCategoryScores(IList<CategoryScore> target, AssessmentRow latest, IList<Control> controls, List<Finding> open)
    {
        var categoryScores = latest is null ? new Dictionary<string, int>() : Json.Read<Dictionary<string, int>>(latest.ScoreByCategoryJson);
        foreach (var category in ControlCategories.All)
        {
            var categoryControls = controls.Where(c => c.Category == category).ToList();
            if (categoryControls.Count == 0 && !categoryScores.ContainsKey(category))
            {
                continue;
            }
            var categoryOpen = open.Where(x => x.Category == category).ToList();
            target.Add(new CategoryScore
            {
                Category = category,
                Score = categoryScores.TryGetValue(category, out var score) ? score : PerfectCategoryScore,
                Open = categoryOpen.Count,
                Critical = categoryOpen.Count(x => x.Severity == Severity.Critical),
                PointsToGain = categoryOpen.GroupBy(x => x.ControlId).Select(g => ScoreCalculator.Points(g.Max(x => x.Severity))).Sum(),
                Controls = categoryControls.Count,
            });
        }
    }

    private static List<PostureAction> GetTopActions(List<Finding> open) =>
        open
            .OrderByDescending(x => x.State == FindingState.Regressed)
            .ThenByDescending(x => x.Severity)
            .ThenByDescending(x => x.IsPastDue)
            .ThenBy(x => x.DueDate)
            .Take(TopActionCount)
            .Select(x => new PostureAction
            {
                FindingId = x.Id, ControlId = x.ControlId, Title = x.Title, Severity = x.Severity, AssetName = x.AssetName,
                Points = ScoreCalculator.Points(x.Severity), RemediationKind = x.RemediationKind, State = x.State, DueDate = x.DueDate,
                Regressed = x.State == FindingState.Regressed, PastDue = x.IsPastDue,
            }).ToList();

    private static string GetRequirementStatus(List<string> controlIds, HashSet<string> failing, HashSet<string> accepted)
    {
        if (controlIds.Any(failing.Contains))
        {
            return StatusFailing;
        }
        return controlIds.Any(accepted.Contains) ? StatusAccepted : StatusPassing;
    }

    public async Task<IList<FrameworkCoverage>> GetCoverageAsync()
    {
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var controls = await controlRegistry.GetActiveControlsAsync();
        var findings = await db.Findings.AsNoTracking().Where(x => x.ScenarioId == scenarioId).Select(x => new { x.ControlId, x.State }).ToListAsync();
        var failing = findings.Where(f => _openStates.Contains(f.State)).Select(f => f.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var accepted = findings.Where(f => f.State == nameof(FindingState.RiskAccepted)).Select(f => f.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var result = new List<FrameworkCoverage>();
        foreach (var framework in controls.SelectMany(c => c.Frameworks).Select(f => f.Framework).Where(f => f is not null).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(f => f))
        {
            var coverage = new FrameworkCoverage
            {
                Framework = framework,
                Title = FrameworkTitles.TryGetValue(framework, out var t) ? t : framework,
                Verified = false,
            };
            var requirements = controls
                .SelectMany(c => c.Frameworks.Where(f => string.Equals(f.Framework, framework, StringComparison.OrdinalIgnoreCase)).Select(f => (f.Ref, c.Id)))
                .GroupBy(x => x.Ref).OrderBy(g => g.Key, Comparer<string>.Create(RulePackParser.CompareVersions));
            foreach (var requirement in requirements)
            {
                var ids = requirement.Select(x => x.Id).Distinct().ToList();
                var status = GetRequirementStatus(ids, failing, accepted);
                coverage.Items.Add(new RequirementCoverage { Ref = requirement.Key, ControlIds = ids, Status = status });
            }
            coverage.Requirements = coverage.Items.Count;
            coverage.Passing = coverage.Items.Count(i => i.Status == StatusPassing);
            coverage.Failing = coverage.Items.Count(i => i.Status == StatusFailing);
            coverage.Accepted = coverage.Items.Count(i => i.Status == StatusAccepted);
            result.Add(coverage);
        }
        return result;
    }
}

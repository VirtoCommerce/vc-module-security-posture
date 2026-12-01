using System;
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

    public static readonly IDictionary<string, string> FrameworkTitles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["pci-dss-4.0.1"] = "PCI DSS 4.0.1",
        ["owasp-asvs-5.0"] = "OWASP ASVS 5.0",
        ["owasp-api-2023"] = "OWASP API Security Top 10 (2023)",
        ["cis-v8"] = "CIS Controls v8",
        ["iso-27001-2022"] = "ISO/IEC 27001:2022",
    };

    public int GetPoints(Severity severity) => ScoreCalculator.Points(severity);

    public async Task<PostureSummary> GetSummaryAsync()
    {
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var now = clock.UtcNow;
        var completed = new[] { nameof(AssessmentState.Completed), nameof(AssessmentState.CompletedWithErrors) };
        var recent = await db.Assessments.AsNoTracking()
            .Where(x => x.ScenarioId == scenarioId && completed.Contains(x.State))
            .OrderByDescending(x => x.CreatedDate).Take(60)
            .Select(x => new { x.Id, x.CreatedDate, x.Score, x.ScoreByCategoryJson, x.Passed, x.Failed, x.Trigger, x.State, x.CompletedDate, x.OpenedFindings, x.ResolvedFindings, x.RegressedFindings })
            .ToListAsync();
        var latest = recent.FirstOrDefault();
        var weekAgo = recent.FirstOrDefault(x => x.CreatedDate <= now.AddDays(-7)) ?? recent.LastOrDefault();

        var findings = await db.Findings.AsNoTracking().Where(x => x.ScenarioId == scenarioId).ToListAsync();
        var open = findings.Where(x => _openStates.Contains(x.State)).Select(x => x.ToModel(new Finding())).ToList();
        var resolved = findings.Where(x => x.ResolvedDate.HasValue && x.ResolvedDate > now.AddDays(-90)).ToList();
        var controls = await controlRegistry.GetActiveControlsAsync();
        var profile = await profileService.GetDefaultAsync();
        var target = Convert.ToInt32(await settingsManager.GetValueAsync<int>(ModuleConstants.Settings.General.ScoreTarget));

        var summary = new PostureSummary
        {
            Score = latest?.Score ?? 0,
            ScoreDelta = latest is null || weekAgo is null ? 0 : latest.Score - weekAgo.Score,
            Target = target,
            Environment = environment.EnvironmentName,
            ScenarioId = scenarioId,
            LastAssessment = latest is null ? null : new Assessment
            {
                Id = latest.Id, CreatedDate = latest.CreatedDate, Score = latest.Score, Passed = latest.Passed, Failed = latest.Failed,
                Trigger = latest.Trigger, State = Enum.Parse<AssessmentState>(latest.State), CompletedDate = latest.CompletedDate,
                OpenedFindings = latest.OpenedFindings, ResolvedFindings = latest.ResolvedFindings, RegressedFindings = latest.RegressedFindings,
            },
            OpenTotal = open.Count,
            Regressed = open.Count(x => x.State == FindingState.Regressed),
            PastDue = open.Count(x => x.IsPastDue),
            MeanHoursToResolve = resolved.Count == 0 ? null : Math.Round(resolved.Average(x => (x.ResolvedDate.Value - x.FirstSeenDate).TotalHours), 1),
            ControlsPassing = latest?.Passed ?? 0,
            ControlsEvaluated = (latest?.Passed ?? 0) + (latest?.Failed ?? 0),
        };
        foreach (var s in Enum.GetValues<Severity>())
        {
            summary.OpenBySeverity[s.ToString()] = open.Count(x => x.Severity == s);
        }

        var categoryScores = latest is null ? new Dictionary<string, int>() : Json.Read<Dictionary<string, int>>(latest.ScoreByCategoryJson);
        foreach (var category in ControlCategories.All)
        {
            var categoryControls = controls.Where(c => c.Category == category).ToList();
            if (categoryControls.Count == 0 && !categoryScores.ContainsKey(category)) continue;
            var categoryOpen = open.Where(x => x.Category == category).ToList();
            summary.Categories.Add(new CategoryScore
            {
                Category = category,
                Score = categoryScores.TryGetValue(category, out var score) ? score : 100,
                Open = categoryOpen.Count,
                Critical = categoryOpen.Count(x => x.Severity == Severity.Critical),
                PointsToGain = categoryOpen.GroupBy(x => x.ControlId).Sum(g => ScoreCalculator.Points(g.Max(x => x.Severity))),
                Controls = categoryControls.Count,
            });
        }

        summary.TopActions = open
            .OrderByDescending(x => x.State == FindingState.Regressed)
            .ThenByDescending(x => x.Severity)
            .ThenByDescending(x => x.IsPastDue)
            .ThenBy(x => x.DueDate)
            .Take(6)
            .Select(x => new PostureAction
            {
                FindingId = x.Id, ControlId = x.ControlId, Title = x.Title, Severity = x.Severity, AssetName = x.AssetName,
                Points = ScoreCalculator.Points(x.Severity), RemediationKind = x.RemediationKind, State = x.State, DueDate = x.DueDate,
                OwnerName = x.OwnerName, Regressed = x.State == FindingState.Regressed, PastDue = x.IsPastDue,
            }).ToList();

        summary.Trend = recent
            .GroupBy(x => x.CreatedDate.Date)
            .Select(g => new TrendPoint { Date = g.Key, Score = g.First().Score })
            .OrderBy(x => x.Date).TakeLast(30).ToList();

        summary.PendingChanges = await db.ChangeRequests.CountAsync(x => x.State == nameof(ChangeState.PendingApproval));
        summary.PendingRiskAcceptances = await db.RiskAcceptances.CountAsync(x => x.State == nameof(RiskAcceptanceState.Pending));
        var soon = now.AddDays(14);
        summary.ExpiringExceptions = await db.RiskAcceptances.CountAsync(x => x.State == nameof(RiskAcceptanceState.Approved) && x.ExpiresDate < soon);
        summary.RuleUpdatesWaiting = await db.RulePackVersions.CountAsync(x => x.State == nameof(RulePackState.Staged));
        summary.Frameworks = await GetCoverageAsync();
        return summary;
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
                var status = ids.Any(failing.Contains) ? "Failing" : ids.Any(accepted.Contains) ? "Accepted" : "Passing";
                coverage.Items.Add(new RequirementCoverage { Ref = requirement.Key, ControlIds = ids, Status = status });
            }
            coverage.Requirements = coverage.Items.Count;
            coverage.Passing = coverage.Items.Count(i => i.Status == "Passing");
            coverage.Failing = coverage.Items.Count(i => i.Status == "Failing");
            coverage.Accepted = coverage.Items.Count(i => i.Status == "Accepted");
            result.Add(coverage);
        }
        return result;
    }
}

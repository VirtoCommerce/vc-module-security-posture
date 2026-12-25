using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public static class ScoreCalculator
{
    private const int CriticalPoints = 10;
    private const int HighPoints = 5;
    private const int MediumPoints = 2;
    private const int LowPoints = 1;

    /// <summary>The score when every control passes, or nothing was evaluated.</summary>
    private const int PerfectScore = 100;

    private const string OtherCategory = "Other";

    public static int Points(Severity severity) => severity switch
    {
        Severity.Critical => CriticalPoints,
        Severity.High => HighPoints,
        Severity.Medium => MediumPoints,
        _ => LowPoints,
    };

    public static Severity EffectiveSeverity(Control control, Profile profile)
    {
        var ov = profile?.Overrides.FirstOrDefault(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(ov?.Severity) && Enum.TryParse<Severity>(ov.Severity, true, out var s))
        {
            return s;
        }
        return control.Severity == "from-advisory" ? Severity.High : control.GetSeverity();
    }

    /// <summary>
    /// The severity of one failure: the profile's override when it names one, else the advisory's for an advisory
    /// failure, else the control's. The finding and the score both use it.
    /// </summary>
    public static Severity FailureSeverity(CheckResult result, Control control, Profile profile)
    {
        if (HasSeverityOverride(control, profile))
        {
            return EffectiveSeverity(control, profile);
        }
        return result.Evidence is not null && result.Evidence.TryGetValue("advisory.severity", out var advisory) && Enum.TryParse<Severity>(advisory?.ToString(), true, out var parsed)
            ? parsed
            : EffectiveSeverity(control, profile);
    }

    private static bool HasSeverityOverride(Control control, Profile profile) =>
        profile?.Overrides.Any(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(o.Severity)) == true;

    /// <summary>A control earns its points when every asset it checks passes. Score = earned / possible, per category and overall.</summary>
    public static void Apply(Assessment assessment, IList<Control> controls, Profile profile)
    {
        var byControl = assessment.Results.GroupBy(r => r.ControlId).ToList();
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var earned = 0;
        var possible = 0;
        var categories = new Dictionary<string, (int Earned, int Possible)>();
        foreach (var group in byControl)
        {
            if (ScoreControl(assessment, group, controlMap, profile) is not { } scored)
            {
                continue;
            }
            possible += scored.Points;
            if (scored.Passed)
            {
                earned += scored.Points;
            }
            categories.TryGetValue(scored.Category, out var c);
            categories[scored.Category] = (c.Earned + (scored.Passed ? scored.Points : 0), c.Possible + scored.Points);
        }
        assessment.Score = Percent(earned, possible);
        assessment.ScoreByCategory = categories.ToDictionary(kv => kv.Key, kv => Percent(kv.Value.Earned, kv.Value.Possible));
    }

    /// <summary>Counts one control's outcomes on the assessment; null when the control earns no points either way.</summary>
    private static (string Category, int Points, bool Passed)? ScoreControl(
        Assessment assessment, IGrouping<string, CheckResult> group, Dictionary<string, Control> controlMap, Profile profile)
    {
        var results = group.ToList();
        var outcomes = results.Select(r => r.Outcome).ToList();
        assessment.Errors += outcomes.Count(o => o == CheckOutcome.Error);
        if (outcomes.All(o => o is CheckOutcome.NotApplicable or CheckOutcome.Disabled))
        {
            assessment.NotApplicable++;
            return null;
        }
        if (!controlMap.TryGetValue(group.Key, out var control))
        {
            return null;
        }
        if (Outcome(results, control, profile) is not { } outcome)
        {
            return null;
        }
        var (points, passed) = outcome;
        if (passed)
        {
            assessment.Passed++;
        }
        else
        {
            assessment.Failed++;
        }
        return (control.Category ?? OtherCategory, points, passed);
    }

    /// <summary>
    /// The points of one control on a run and whether every evaluated asset passed; null when nothing was evaluated.
    /// A failing control weighs as its worst failure, so a Medium advisory costs Medium points, as its finding says.
    /// </summary>
    private static (int Points, bool Passed)? Outcome(IList<CheckResult> results, Control control, Profile profile)
    {
        var evaluated = results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail).ToList();
        if (evaluated.Count == 0)
        {
            return null;
        }
        var failing = evaluated.Where(r => r.Outcome == CheckOutcome.Fail).ToList();
        return failing.Count == 0
            ? (Points(EffectiveSeverity(control, profile)), true)
            : (failing.Max(r => Points(FailureSeverity(r, control, profile))), false);
    }

    /// <summary>
    /// Explains a stored score: points earned and possible, and the score points the failing checks hold back,
    /// split into checks whose findings are all accepted risks and the rest.
    /// </summary>
    /// <param name="results">The check results of the assessment.</param>
    /// <param name="controls">The active controls.</param>
    /// <param name="profile">The profile the assessment was scored with.</param>
    /// <param name="acceptedOnlyControls">Failing controls whose every unresolved finding is an accepted risk.</param>
    public static ScoreBreakdown Explain(IEnumerable<CheckResult> results, IList<Control> controls, Profile profile, ISet<string> acceptedOnlyControls)
    {
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var earned = 0;
        var possible = 0;
        var accepted = 0;
        var acceptedChecks = 0;
        foreach (var group in results.GroupBy(r => r.ControlId, StringComparer.OrdinalIgnoreCase))
        {
            if (!controlMap.TryGetValue(group.Key, out var control) || Outcome(group.ToList(), control, profile) is not { } outcome)
            {
                continue;
            }
            possible += outcome.Points;
            if (outcome.Passed)
            {
                earned += outcome.Points;
            }
            else if (acceptedOnlyControls.Contains(group.Key))
            {
                accepted += outcome.Points;
                acceptedChecks++;
            }
        }
        var score = Percent(earned, possible);
        var withAccepted = Percent(earned + accepted, possible);
        return new ScoreBreakdown
        {
            PointsEarned = earned,
            PointsPossible = possible,
            AcceptedChecks = acceptedChecks,
            HeldByAcceptedRisks = withAccepted - score,
            HeldByOther = PerfectScore - withAccepted,
        };
    }

    private static int Percent(int earned, int possible) =>
        possible == 0 ? PerfectScore : (int)Math.Round((double)PerfectScore * earned / possible, MidpointRounding.AwayFromZero);
}

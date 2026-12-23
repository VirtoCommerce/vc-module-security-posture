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
        var outcomes = group.Select(r => r.Outcome).ToList();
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
        var evaluated = outcomes.Where(o => o is CheckOutcome.Pass or CheckOutcome.Fail).ToList();
        if (evaluated.Count == 0)
        {
            return null;
        }
        var points = Points(EffectiveSeverity(control, profile));
        var passed = evaluated.All(o => o == CheckOutcome.Pass);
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

    private static int Percent(int earned, int possible) =>
        possible == 0 ? PerfectScore : (int)Math.Round((double)PerfectScore * earned / possible, MidpointRounding.AwayFromZero);
}

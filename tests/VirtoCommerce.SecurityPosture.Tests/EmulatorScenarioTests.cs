using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Runs every emulator scenario through the real rule engine on top of a hardened installation, the way
/// FactCollector applies the overlay, and checks that each scenario shows the problem it is written for.
/// </summary>
public class EmulatorScenarioTests
{
    private static IDictionary<string, object> Hardened()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "rules", "facts", "example-hardened-production.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return (IDictionary<string, object>)FactJson.FromElement(doc.RootElement);
    }

    private static IList<Control> Controls() =>
        RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

    private static List<CheckResult> Evaluate(IDictionary<string, object> overlay)
    {
        var facts = FactJson.Normalize(Hardened());
        if (overlay is not null)
        {
            FactJson.Merge(facts, FactJson.Normalize(overlay));
        }
        var evaluator = new CelRuleEvaluator();
        return Controls().Where(c => c.Check?.Kind != "advisory").SelectMany(c => evaluator.Evaluate(c, facts, null)).ToList();
    }

    public static TheoryData<string> ScenarioIds()
    {
        var data = new TheoryData<string>();
        foreach (var s in new EmulatorService(null, null).GetScenarios()) data.Add(s.Id);
        return data;
    }

    [Theory]
    [MemberData(nameof(ScenarioIds))]
    public void Scenario_EvaluatesWithoutErrors_AndShowsItsProblem(string id)
    {
        var scenario = new EmulatorService(null, null).GetScenario(id);
        var results = Evaluate(scenario.Facts);

        Assert.Empty(results.Where(r => r.Outcome == CheckOutcome.Error).Select(r => $"{r.ControlId}: {r.Detail}"));
        Assert.NotEmpty(scenario.Steps);
        Assert.All(scenario.Steps, s => Assert.True(s.UiPath.Count > 0, $"{id}/{s.TaskId} lacks a UI path"));
        // approving is a person's decision (four-eyes): the only step an agent can't take
        Assert.All(scenario.Steps.Where(s => s.McpPath.Count == 0), s => Assert.StartsWith("Approve", s.Title));
        if (id != "advisory-published") // its problem is an advisory, matched outside CEL
        {
            Assert.Contains(results, r => r.Outcome == CheckOutcome.Fail);
        }
    }

    [Fact]
    public void Regression_BaselineIsBetterThanAfterDeploy()
    {
        var scenario = new EmulatorService(null, null).GetScenario("post-deploy-regression");
        var before = Evaluate(scenario.Baseline).Count(r => r.Outcome == CheckOutcome.Fail);
        var after = Evaluate(scenario.Facts).Count(r => r.Outcome == CheckOutcome.Fail);
        Assert.True(after > before, $"baseline {before} failures, after deploy {after}");
    }
}

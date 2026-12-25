using System;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>The rule-pack fields the home reads: impact, worse-together combinations and the problem a finding names.</summary>
public class RulePackContentTests
{
    // ---------- Impact and combinations in rule packs ----------

    [Fact]
    public void BuiltinPack_SaysWhomEachFixAffects_AndWhichFindingsAreWorseTogether()
    {
        var controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

        Assert.All(controls, c => Assert.Contains(c.Impact, new[] { "none", "admins", "everyone" }));
        Assert.Equal("everyone", controls.Single(c => c.Id == "VC-IAM-001").Impact);
        var swagger = controls.Single(c => c.Id == "VC-APP-003");
        Assert.Equal(["VC-IAM-004"], swagger.WorseWith.Select(w => w.Control));
        Assert.False(string.IsNullOrWhiteSpace(swagger.WorseWith[0].Text));
    }

    // ---------- A finding names the problem, the control the goal ----------

    [Fact]
    public void BuiltinPack_NamesTheProblemOfEveryControl()
    {
        var controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

        Assert.All(controls, c => Assert.False(string.IsNullOrWhiteSpace(c.Problem), c.Id));
        Assert.All(controls, c => Assert.NotEqual(c.Title, c.Problem));
        Assert.Equal("Security Guard doesn't stop risky changes (Observe or Off)", controls.Single(c => c.Id == "VC-IAM-011").FindingTitle("Installation"));
        Assert.Equal("Microsoft.Bcl.Cryptography 10.0.0 has a known vulnerability",
            controls.Single(c => c.Id == "VC-SC-001").FindingTitle("Microsoft.Bcl.Cryptography 10.0.0"));
    }

    [Fact]
    public void FindingTitle_IsTheControlTitle_WhenThePackNamesNoProblem()
    {
        Assert.Equal("Rule holds", new Control { Title = "Rule holds" }.FindingTitle("x"));
        Assert.Equal("API key ? is old", new Control { Title = "t", Problem = "API key {asset} is old" }.FindingTitle(null));
    }

    [Fact]
    public void Pack_WithAProblem_Parses()
    {
        var control = RulePackParser.Parse(Pack("    problem: \"x\"")).Controls.Single();
        Assert.Equal("x", control.Problem);
    }

    [Fact]
    public void Pack_WithATooLongProblem_IsRejected()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse(Pack("    problem: " + new string('x', 257))));
        Assert.Contains("problem is longer", ex.Message);
    }

    private static string Pack(string extra) => $$"""
        apiVersion: securityposture.virtocommerce.com/v1
        kind: RulePack
        metadata: { id: t, version: 1.0.0 }
        controls:
          - id: VC-T-1
            title: T
            category: Configuration
            severity: low
        {{extra}}
            check: { facts: [configuration], cel: "true" }
        """;

    [Theory]
    [InlineData("    impact: sometimes", "impact 'sometimes'")]
    [InlineData("    worseWith:\n      - { control: VC-T-1, text: \"self\" }", "names another control")]
    [InlineData("    worseWith:\n      - { control: VC-T-2 }", "needs a text")]
    public void Pack_WithAWrongImpactOrCombination_IsRejected(string extra, string message)
    {
        var yaml = $$"""
            apiVersion: securityposture.virtocommerce.com/v1
            kind: RulePack
            metadata: { id: t, version: 1.0.0 }
            controls:
              - id: VC-T-1
                title: T
                category: Configuration
                severity: low
            {{extra}}
                check: { facts: [configuration], cel: "true" }
            """;
        var ex = Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse(yaml));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public void PackUpdate_ReportsAChangedImpact()
    {
        var before = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.Single(c => c.Id == "VC-SES-001");
        var after = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.Single(c => c.Id == "VC-SES-001");
        after.Impact = "everyone";

        Assert.Equal(["impact"], RuleSourceService.ChangedParts(before, after));
    }
}

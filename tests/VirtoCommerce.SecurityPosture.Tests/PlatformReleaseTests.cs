using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>Where a platform version stands against the Stable releases, and the three release rules (VC-SC-003..005).</summary>
public class PlatformReleaseTests
{
    // the Stable releases as published on 2026-12-11; Stable 13 was never published
    private static readonly IList<StableRelease> Releases =
    [
        new(12, new Version(3, 917, 16)),
        new(14, new Version(3, 1007, 35)),
        new(15, new Version(3, 1039, 26)),
        new(16, new Version(3, 1076, 28)),
    ];

    [Theory]
    //        version        channel     stable behind missingHotfix  name (the update to make)
    [InlineData("3.1076.28", "stable", 16, 0, false, "Stable 16 (3.1076.28)")] // the latest Stable, latest build
    [InlineData("3.1076.20", "stable", 16, 0, true, "Stable 16 (3.1076.28)")]  // the latest Stable, hotfixes out
    [InlineData("3.1113.0", "edge", 0, 0, false, "Stable 16 (3.1076.28)")]     // newer than the latest Stable
    [InlineData("3.1050.0", "between", 0, 1, false, "Stable 16 (3.1076.28)")]  // an Edge build between 15 and 16
    [InlineData("3.1039.20", "stable", 15, 1, false, "Stable 16 (3.1076.28)")] // one behind: no hotfix finding, update instead
    [InlineData("3.1007.35", "stable", 14, 2, false, "Stable 16 (3.1076.28)")] // two behind
    [InlineData("3.950.0", "between", 0, 3, false, "Stable 16 (3.1076.28)")]   // between 12 and 14
    public void Classify_PlacesTheVersion(string version, string channel, long stable, long behind, bool missingHotfix, string name)
    {
        var item = PlatformReleaseFactProvider.Classify(Version.Parse(version), Releases);

        Assert.Equal(channel, item["channel"]);
        Assert.Equal(stable, item["stable"]);
        Assert.Equal(behind, item["behind"]);
        Assert.Equal(missingHotfix, item["missingHotfix"]);
        Assert.Equal(name, item["name"]);
        Assert.Equal("platform", item["id"]);
    }

    [Theory]
    //        version        VC-SC-003 (medium) VC-SC-004 (critical) VC-SC-005 (hotfix)
    [InlineData("3.1076.28", true, true, true)]
    [InlineData("3.1113.0", true, true, true)]   // Edge: no warnings
    [InlineData("3.1076.20", true, true, false)] // hotfixes out
    [InlineData("3.1050.0", false, true, true)]  // between: update to the nearest Stable
    [InlineData("3.1039.26", false, true, true)] // one behind
    [InlineData("3.1007.35", true, false, true)] // two behind: critical only
    [InlineData("3.917.16", true, false, true)]  // three behind
    public void ReleaseRules_FollowTheReleaseStrategy(string version, bool latest, bool notTooOld, bool hotfixes)
    {
        var facts = new Dictionary<string, object>
        {
            ["platformRelease"] = new List<object> { PlatformReleaseFactProvider.Classify(Version.Parse(version), Releases) },
        };
        var controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.ToDictionary(c => c.Id);
        var evaluator = new CelRuleEvaluator();

        Assert.Equal(latest, Passes("VC-SC-003"));
        Assert.Equal(notTooOld, Passes("VC-SC-004"));
        Assert.Equal(hotfixes, Passes("VC-SC-005"));

        bool Passes(string id)
        {
            var result = Assert.Single(evaluator.Evaluate(controls[id], facts, null));
            Assert.Equal("platform", result.AssetKey);
            Assert.NotEqual(CheckOutcome.Error, result.Outcome);
            return result.Outcome == CheckOutcome.Pass;
        }
    }

    [Fact]
    public void ReleaseRules_CheckNothing_WithoutTheStableList()
    {
        var facts = new Dictionary<string, object> { ["platformRelease"] = new List<object>() };
        var control = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.First(c => c.Id == "VC-SC-003");

        Assert.Empty(new CelRuleEvaluator().Evaluate(control, facts, null));
    }

    [Fact]
    public void Problem_NamesTheUpdate()
    {
        var control = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.First(c => c.Id == "VC-SC-004");

        Assert.Equal("The platform is two or more Stable releases behind and gets no hotfixes: update to Stable 16 (3.1076.28)",
            control.FindingTitle("Stable 16 (3.1076.28)"));
    }
}

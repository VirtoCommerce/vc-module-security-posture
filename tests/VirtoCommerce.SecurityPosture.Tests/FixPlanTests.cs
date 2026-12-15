using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// A vulnerable package is fixed by updating what brought it: the platform, a module or the .NET runtime. A Virto
/// advisory (VCSA) names the release that fixes it on each line; without one, Virto Commerce or the module's author is asked.
/// </summary>
public class FixPlanTests
{
    private static readonly Control Control = new() { Id = "VC-SC-001" };

    private static readonly Advisory Library = new()
    {
        Id = "GHSA-lib1|Microsoft.Bcl.Cryptography|10.0.0|10.0.16", Summary = "Denial of service", Severity = Severity.High,
        PackageName = "Microsoft.Bcl.Cryptography", Introduced = "10.0.0", Fixed = "10.0.16", Aliases = ["CVE-2026-1"],
    };

    private const string Summary = "The platform could be made to stop responding.";
    private const string Details = "Every installation is affected.";

    /// <summary>One range per line: Stable 16 fixed in 3.1076.26, Edge in 3.1108.0.</summary>
    private static IEnumerable<Advisory> PlatformVcsa(string alias) =>
    [
        new() { Id = "VCSA-2026-0010|VirtoCommerce.Platform.Core|3.1040.0|3.1076.26", PackageName = "VirtoCommerce.Platform.Core", Introduced = "3.1040.0", Fixed = "3.1076.26", Aliases = [alias], Severity = Severity.High, Summary = Summary, Details = Details },
        new() { Id = "VCSA-2026-0010|VirtoCommerce.Platform.Core|3.1077.0|3.1108.0", PackageName = "VirtoCommerce.Platform.Core", Introduced = "3.1077.0", Fixed = "3.1108.0", Aliases = [alias], Severity = Severity.High, Summary = Summary, Details = Details },
    ];

    private static IDictionary<string, object> Facts(string platform, string libraryOwner = "platform", string libraryVersion = "10.0.2") => new Dictionary<string, object>
    {
        ["installation"] = new Dictionary<string, object> { ["platformVersion"] = platform },
        ["modules"] = new Dictionary<string, object> { ["VirtoCommerce.Catalog"] = "3.1010.0", ["Acme.Erp"] = "1.2.0" },
        ["packages"] = new List<object>
        {
            Package("Microsoft.Bcl.Cryptography", libraryVersion, libraryOwner),
            Package("VirtoCommerce.Platform.Core", platform, "platform"),
        },
    };

    private static Dictionary<string, object> Package(string name, string version, string owner) => new()
    {
        ["name"] = name, ["version"] = version, ["module"] = owner, ["source"] = "loaded", ["otherVersions"] = new List<object>(),
    };

    private static IDictionary<string, object> Failed(IDictionary<string, object> facts, IEnumerable<Advisory> advisories, string package = "Microsoft.Bcl.Cryptography") =>
        AdvisoryMatcher.Match(Control, facts, advisories.ToList()).Single(r => r.Outcome == CheckOutcome.Fail && r.AssetKey == package).Evidence;

    [Theory]
    [InlineData("3.1076.20", "3.1076.26")]
    [InlineData("3.1107.0", "3.1108.0")]
    public void LibraryCve_LinkedByAVirtoAdvisory_IsFixedByThePlatformReleaseOfTheInstallationsLine(string platform, string fixedIn)
    {
        var evidence = Failed(Facts(platform), PlatformVcsa("GHSA-lib1").Append(Library));

        Assert.Equal("platform", evidence["component"]);
        Assert.Equal(platform, evidence["componentVersion"]);
        Assert.Equal(AdvisoryMatcher.OwnerVirto, evidence["owner"]);
        Assert.Equal(AdvisoryMatcher.FixAvailable, evidence["fix.status"]);
        Assert.Equal(fixedIn, evidence["fix.version"]);
        Assert.Equal("VCSA-2026-0010", evidence["fix.advisory"]);
        // one Virto advisory governs the fix: its texts say what could happen
        Assert.Equal(Summary, evidence["fix.summary"]);
        Assert.Equal(Details, evidence["fix.details"]);
    }

    [Fact]
    public void LibraryCve_IsLinked_ByTheCveAliasToo()
    {
        var evidence = Failed(Facts("3.1076.20"), PlatformVcsa("CVE-2026-1").Append(Library));

        Assert.Equal("3.1076.26", evidence["fix.version"]);
    }

    [Fact]
    public void LibraryCve_WithoutAVirtoAdvisory_InAVirtoComponent_AsksVirtoCommerce()
    {
        var evidence = Failed(Facts("3.1076.20"), [Library]);

        Assert.Equal(AdvisoryMatcher.FixWaiting, evidence["fix.status"]);
        Assert.Null(evidence["fix.version"]);
    }

    [Fact]
    public void LibraryCve_InAPartnerModule_AsksTheModulesAuthor()
    {
        var evidence = Failed(Facts("3.1076.20", libraryOwner: "Acme.Erp"), PlatformVcsa("GHSA-lib1").Append(Library));

        Assert.Equal("Acme.Erp", evidence["component"]);
        Assert.Equal("1.2.0", evidence["componentVersion"]);
        Assert.Equal(AdvisoryMatcher.OwnerPartner, evidence["owner"]);
        Assert.Equal(AdvisoryMatcher.FixAuthor, evidence["fix.status"]);
    }

    [Fact]
    public void RuntimePackage_IsFixedByWhoeverHostsThePlatform_WithTheDotnetVersion()
    {
        var runtime = new Advisory { Id = "GHSA-rt|Microsoft.NETCore.App.Runtime.win-x64|10.0.0|10.0.16", PackageName = "Microsoft.NETCore.App.Runtime.win-x64", Introduced = "10.0.0", Fixed = "10.0.16", Severity = Severity.High };
        var facts = Facts("3.1107.0");
        ((List<object>)facts["packages"]).Add(Package("Microsoft.NETCore.App.Runtime.win-x64", "10.0.15", "runtime"));

        var evidence = Failed(facts, [runtime], "Microsoft.NETCore.App.Runtime.win-x64");

        Assert.Equal(AdvisoryMatcher.OwnerHosting, evidence["owner"]);
        Assert.Equal(AdvisoryMatcher.FixHosting, evidence["fix.status"]);
        Assert.Equal("10.0.16", evidence["fix.version"]);
    }

    [Fact]
    public void VirtoAdvisory_OnThePlatformItself_NamesTheReleaseOfTheLine()
    {
        var evidence = Failed(Facts("3.1076.20"), PlatformVcsa("CVE-none"), "VirtoCommerce.Platform.Core");

        Assert.Equal(AdvisoryMatcher.FixAvailable, evidence["fix.status"]);
        Assert.Equal("3.1076.26", evidence["fix.version"]);
    }

    [Fact]
    public void SeveralVirtoAdvisories_OnTheSameRelease_AreFixedByTheNewestFix()
    {
        Advisory Edge(string id, string fixedIn) => new() { Id = $"{id}|VirtoCommerce.Platform.Core|3.1077.0|{fixedIn}", PackageName = "VirtoCommerce.Platform.Core", Introduced = "3.1077.0", Fixed = fixedIn, Severity = Severity.High };

        var evidence = Failed(Facts("3.1107.0"), [Edge("VCSA-2026-0012", "3.1109.0"), Edge("VCSA-2026-0014", "3.1111.0")], "VirtoCommerce.Platform.Core");

        Assert.Equal("3.1111.0", evidence["fix.version"]);
        Assert.Equal("VCSA-2026-0014", evidence["fix.advisory"]);
        // several advisories: no single summary to put in the title
        Assert.Null(evidence["fix.summary"]);
    }

    [Fact]
    public void AnAvailableUpdate_IsOffered_EvenWhenAnotherAdvisoryHasNoFixYet()
    {
        Advisory Edge(string id, string fixedIn) => new() { Id = $"{id}|VirtoCommerce.Platform.Core|3.1077.0|{fixedIn}", PackageName = "VirtoCommerce.Platform.Core", Introduced = "3.1077.0", Fixed = fixedIn, Severity = Severity.High };

        var evidence = Failed(Facts("3.1107.0"), [Edge("VCSA-2026-0012", "3.1109.0"), Edge("VCSA-2026-0014", "3.1111.0"), Edge("VCSA-2026-0016", null)], "VirtoCommerce.Platform.Core");

        Assert.Equal(AdvisoryMatcher.FixAvailable, evidence["fix.status"]);
        Assert.Equal("3.1111.0", evidence["fix.version"]);
        Assert.Equal("VCSA-2026-0016", evidence["fix.openAdvisory"]);
    }

    [Fact]
    public void AnOldCopyAModuleShips_IsNotSentToTheCopysOwnFix()
    {
        // Cart ships Customer.Core 3.1028.0; the Customer advisory's fix (3.1029.3) is a Customer release, not a Cart one.
        // Customer.Core isn't loaded yet (listed by deps.json), so Cart's copy may be the one that loads and counts
        var customer = new Advisory { Id = "VCSA-2026-0004|VirtoCommerce.CustomerModule.Core|3.1012.0|3.1029.3", PackageName = "VirtoCommerce.CustomerModule.Core", Introduced = "3.1012.0", Fixed = "3.1029.3", Severity = Severity.High };
        var facts = Facts("3.1107.0");
        facts["packages"] = new List<object>
        {
            new Dictionary<string, object>
            {
                ["name"] = "VirtoCommerce.CustomerModule.Core", ["version"] = "3.1030.0", ["module"] = "VirtoCommerce.Customer", ["source"] = "deps",
                ["otherVersions"] = new List<object> { new Dictionary<string, object> { ["version"] = "3.1028.0", ["module"] = "VirtoCommerce.Cart" } },
            },
        };

        var evidence = Failed(facts, [customer], "VirtoCommerce.CustomerModule.Core");

        Assert.Equal("VirtoCommerce.Cart", evidence["component"]);
        Assert.Equal(AdvisoryMatcher.FixWaiting, evidence["fix.status"]);
        Assert.Null(evidence["fix.version"]);
    }

    [Fact]
    public void ALineWithoutAFix_EndsWhereTheNextLineStarts()
    {
        // Stable 14 has no fix (open range from 0); Stable 16 and Edge are fixed
        Advisory Range(string introduced, string fixedIn) => new() { Id = $"VCSA-2026-0005|VirtoCommerce.Platform.Core|{introduced}|{fixedIn}", PackageName = "VirtoCommerce.Platform.Core", Introduced = introduced, Fixed = fixedIn, Severity = Severity.Critical };
        Advisory[] vcsa = [Range("0", null), Range("3.1040.0", "3.1076.17"), Range("3.1077.0", "3.1104.0")];

        var edge = AdvisoryMatcher.Match(Control, Facts("3.1107.0"), vcsa);
        var stable16 = Failed(Facts("3.1076.10"), vcsa, "VirtoCommerce.Platform.Core");
        var stable14 = Failed(Facts("3.1007.20"), vcsa, "VirtoCommerce.Platform.Core");

        Assert.DoesNotContain(edge, r => r.Outcome == CheckOutcome.Fail && r.AssetKey == "VirtoCommerce.Platform.Core");
        Assert.Equal("3.1076.17", stable16["fix.version"]);
        Assert.Equal(AdvisoryMatcher.FixWaiting, stable14["fix.status"]);
    }

    [Fact]
    public void Installation_OnAFixedRelease_HasNoFinding()
    {
        var results = AdvisoryMatcher.Match(Control, Facts("3.1076.26", libraryVersion: "10.0.16"), PlatformVcsa("GHSA-lib1").Append(Library).ToList());

        Assert.DoesNotContain(results, r => r.Outcome == CheckOutcome.Fail);
    }

    [Theory]
    [InlineData("platform", AdvisoryMatcher.OwnerVirto)]
    [InlineData("VirtoCommerce.Quote", AdvisoryMatcher.OwnerVirto)]
    [InlineData("Acme.Erp", AdvisoryMatcher.OwnerPartner)]
    [InlineData("runtime", AdvisoryMatcher.OwnerHosting)]
    public void Owner_FollowsWhoPublishesTheComponent(string component, string owner) =>
        Assert.Equal(owner, AdvisoryMatcher.OwnerOf(component));
}

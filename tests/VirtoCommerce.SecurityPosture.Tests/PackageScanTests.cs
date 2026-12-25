using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>Every library in the process is checked for advisories, with the version that actually runs.</summary>
public partial class PackageScanTests
{
    [GeneratedRegex(@"^\d+\.\d+\.\d+(\.\d+)?(-[0-9A-Za-z.-]+)?$")]
    private static partial Regex NuGetVersion();

    [Theory]
    [InlineData("13.0.3+abc123", "13.0.3+abc123")] // Normalize leaves the hash; PackageVersion strips it before
    [InlineData("8.0.1.0", "8.0.1")]
    [InlineData("2.1.0-beta.1", "2.1.0-beta.1")]
    [InlineData("0.0.0.0", null)]
    [InlineData("", null)]
    [InlineData("dev", null)]
    public void Normalize_GivesNuGetStyleVersions(string input, string expected)
    {
        Assert.Equal(expected, PackageScan.Normalize(input));
    }

    [Fact]
    public void PackageVersion_OfAPackageAssembly_IsItsNuGetVersion_WithoutTheCommitHash()
    {
        var version = PackageScan.PackageVersion(typeof(FactAttribute).Assembly);

        Assert.NotNull(version);
        Assert.DoesNotContain("+", version);
        Assert.Matches(NuGetVersion(), version);
    }

    [Fact]
    public void LoadedAssemblies_AreListed_WithoutTheSharedFramework_AndByTheirFolder()
    {
        var packages = new PackageList();
        var assemblies = AppDomain.CurrentDomain.GetAssemblies();
        var xunitName = typeof(FactAttribute).Assembly.GetName().Name;
        // a module folder whose bin ships a copy of xunit, the way modules ship libraries the platform loads from a probing copy
        var module = Path.Combine(Path.GetTempPath(), "sp-scan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(module, "bin"));
        File.WriteAllText(Path.Combine(module, "bin", xunitName + ".dll"), "");
        try
        {
            PackageScan.AddLoaded(packages, assemblies, PackageScan.RuntimeDirectory, Path.Combine(module, "no-platform-here"), [("TestModule", module)]);
        }
        finally
        {
            Directory.Delete(module, true);
        }

        var xunit = packages[xunitName];
        Assert.NotNull(xunit);
        Assert.Equal("loaded", xunit["source"]);
        Assert.Equal("TestModule", xunit["module"]); // the module that ships the file
        Assert.Equal("platform", packages[typeof(PackageScanTests).Assembly.GetName().Name]["module"]); // nobody ships it
        Assert.Null(packages["System.Private.CoreLib"]); // the runtime itself is covered by the runtime packs
        Assert.Null(packages["System.Runtime"]);
    }

    [Fact]
    public void ThePlatformsOwnCopy_BelongsToThePlatform_EvenWhenAModuleShipsOne()
    {
        var packages = new PackageList();
        var xunitName = typeof(FactAttribute).Assembly.GetName().Name;
        var module = Path.Combine(Path.GetTempPath(), "sp-scan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(module, "bin"));
        File.WriteAllText(Path.Combine(module, "bin", xunitName + ".dll"), "");
        try
        {
            PackageScan.AddLoaded(packages, AppDomain.CurrentDomain.GetAssemblies(), PackageScan.RuntimeDirectory, AppContext.BaseDirectory, [("TestModule", module)]);
        }
        finally
        {
            Directory.Delete(module, true);
        }

        Assert.Equal("platform", packages[xunitName]["module"]);
    }

    [Fact]
    public void ABuildStampedAssemblyVersion_TakesThePackageVersion()
    {
        var packages = new PackageList();

        packages.Add("Serilog", "4.4.0-main-497f80f", "platform", "loaded");
        packages.Add("Serilog", "4.4.0", "platform", "deps");
        packages.Add("Other", "2.0.0-beta.1", "platform", "loaded");
        packages.Add("Other", "1.9.0", "platform", "deps");

        Assert.Equal("4.4.0", packages["Serilog"]["version"]);
        Assert.Equal("loaded", packages["Serilog"]["source"]);
        Assert.Equal("2.0.0-beta.1", packages["Other"]["version"]); // a real prerelease of another version stays
    }

    [Fact]
    public void RuntimePack_IsListed_WithTheRunningVersion()
    {
        var packages = new PackageList();

        PackageScan.AddRuntime(packages, AppDomain.CurrentDomain.GetAssemblies());

        var runtime = packages[$"Microsoft.NETCore.App.Runtime.{System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}"];
        Assert.NotNull(runtime);
        Assert.Equal(Environment.Version.ToString(3), runtime["version"]);
    }

    [Fact]
    public void DepsJson_AddsShippedPackages()
    {
        var packages = new PackageList();
        var deps = Directory.EnumerateFiles(AppContext.BaseDirectory, "VirtoCommerce.SecurityPosture.Tests.deps.json").Single();

        PackageScan.AddDeps(packages, deps, "platform", null);

        Assert.True(packages.Count > 10);
        Assert.Contains(packages.ToFacts().Cast<IDictionary<string, object>>(), p => p["source"].Equals("deps") && NuGetVersion().IsMatch(p["version"].ToString()));
    }

    [Fact]
    public void DllsWithoutDepsJson_GetTheirFileVersion_WithoutLoading()
    {
        var packages = new PackageList();
        var folder = Path.GetDirectoryName(typeof(FactAttribute).Assembly.Location);
        var xunitName = typeof(FactAttribute).Assembly.GetName().Name;

        PackageScan.AddFiles(packages, folder, "SomeModule");

        var xunit = packages[xunitName];
        Assert.NotNull(xunit);
        Assert.Equal("file", xunit["source"]);
        Assert.Equal("SomeModule", xunit["module"]);
        Assert.Equal(PackageScan.PackageVersion(typeof(FactAttribute).Assembly), xunit["version"]); // same as when loaded
    }

    [Fact]
    public void TheLoadedVersionWins_AndOtherShippedVersionsAreKept()
    {
        var packages = new PackageList();

        packages.Add("Newtonsoft.Json", "13.0.3", "platform", "loaded");
        packages.Add("Newtonsoft.Json", "12.0.1", "VirtoCommerce.Legacy", "deps");
        packages.Add("Newtonsoft.Json", "13.0.3", "VirtoCommerce.Other", "deps");

        var item = packages["newtonsoft.json"];
        Assert.Equal("13.0.3", item["version"]);
        Assert.Equal("loaded", item["source"]);
        var other = Assert.Single((List<object>)item["otherVersions"]);
        Assert.Equal("12.0.1", ((Dictionary<string, object>)other)["version"]);
        Assert.Equal("VirtoCommerce.Legacy", ((Dictionary<string, object>)other)["module"]);
    }

    [Fact]
    public void Advisory_IsMatchedAgainstTheRunningVersion_AndNamesWhereItWasFound()
    {
        var control = new Control { Id = "VC-SC-001" };
        var advisory = new Advisory { Id = "GHSA-test", Summary = "Stack overflow", Severity = Severity.High, PackageName = "Newtonsoft.Json", Fixed = "13.0.1" };
        IDictionary<string, object> Facts(string version, string otherVersion) => new Dictionary<string, object>
        {
            ["packages"] = new List<object>
            {
                new Dictionary<string, object>
                {
                    ["name"] = "Newtonsoft.Json", ["version"] = version, ["module"] = "platform", ["source"] = "loaded",
                    ["otherVersions"] = new List<object> { new Dictionary<string, object> { ["version"] = otherVersion, ["module"] = "VirtoCommerce.Legacy" } },
                },
            },
        };

        var safe = AdvisoryMatcher.Match(control, Facts("13.0.3", "13.0.2"), [advisory]);
        var vulnerable = AdvisoryMatcher.Match(control, Facts("12.0.3", "12.0.1"), [advisory]);
        var shippedOnly = AdvisoryMatcher.Match(control, Facts("13.0.3", "12.0.1"), [advisory]);

        Assert.Equal(CheckOutcome.Pass, Assert.Single(safe).Outcome);

        var fail = Assert.Single(vulnerable);
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Equal("loaded", fail.Evidence["foundIn"]);
        Assert.Equal("platform", fail.Evidence["module"]);
        Assert.Equal("High", fail.Evidence["advisory.severity"]);
        Assert.Equal("12.0.1 (VirtoCommerce.Legacy)", fail.Evidence["otherShippedVersions"]);
        Assert.Equal("13.0.1", fail.Evidence["fixedIn"]);

        // the loaded version is fixed: the older copy a module ships is never used, so it isn't reported
        Assert.Equal(CheckOutcome.Pass, Assert.Single(shippedOnly).Outcome);
    }

    [Fact]
    public void ShippedCopies_CountOnlyWhileNothingLoadsThePackage()
    {
        var control = new Control { Id = "VC-SC-001" };
        var advisory = new Advisory { Id = "GHSA-test", Summary = "Stack overflow", Severity = Severity.High, PackageName = "Newtonsoft.Json", Fixed = "13.0.1" };
        var facts = new Dictionary<string, object>
        {
            ["packages"] = new List<object>
            {
                new Dictionary<string, object>
                {
                    // listed by the platform's deps.json but not loaded yet: the module's copy may be the one that loads
                    ["name"] = "Newtonsoft.Json", ["version"] = "13.0.3", ["module"] = "platform", ["source"] = "deps",
                    ["otherVersions"] = new List<object> { new Dictionary<string, object> { ["version"] = "12.0.1", ["module"] = "VirtoCommerce.Legacy" } },
                },
            },
        };

        var shipped = Assert.Single(AdvisoryMatcher.Match(control, facts, [advisory]));

        Assert.Equal(CheckOutcome.Fail, shipped.Outcome);
        Assert.Equal("shipped", shipped.Evidence["foundIn"]);
        Assert.Equal("VirtoCommerce.Legacy", shipped.Evidence["module"]);
        Assert.Equal("Low", shipped.Evidence["advisory.severity"]);
        Assert.Contains("13.0.3 is the version that runs now", shipped.Detail);
    }
}

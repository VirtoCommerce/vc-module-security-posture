using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// An OSV record can affect several version intervals of one package: a range's events are a sequence of introduced/fixed
/// pairs, and a record can have several ranges. Every interval must match, and every interval must be stored.
/// </summary>
public class OsvRangeTests
{
    // range 1: [0, 1.2.0) and [2.0.0, 2.1.3); range 2: [3.0.0, no fix); a GIT range that must be ignored
    private const string Record = """
        {
          "id": "GHSA-test-0001",
          "summary": "Test vulnerability",
          "aliases": ["CVE-2099-0001"],
          "affected": [
            {
              "package": { "ecosystem": "NuGet", "name": "Acme.Lib" },
              "ranges": [
                { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "1.2.0" }, { "introduced": "2.0.0" }, { "fixed": "2.1.3" } ] },
                { "type": "ECOSYSTEM", "events": [ { "introduced": "3.0.0" } ] },
                { "type": "GIT", "repo": "https://github.com/acme/lib", "events": [ { "introduced": "abc123" }, { "fixed": "def456" } ] }
              ]
            }
          ]
        }
        """;

    [Theory]
    [InlineData("1.0.0", true)]
    [InlineData("1.2.0", false)]
    [InlineData("1.5.0", false)]
    [InlineData("2.0.0", true)]
    [InlineData("2.1.2", true)]
    [InlineData("2.1.3", false)]
    [InlineData("2.9.0", false)]
    [InlineData("3.0.1", true)]
    public void EveryIntervalOfTheRecord_Matches(string version, bool vulnerable)
    {
        var advisories = new List<Advisory>();
        SourceReader.AddOsvRecord(Record, advisories, null);

        Assert.Equal(3, advisories.Count);
        var results = AdvisoryMatcher.Match(new Control { Id = "VC-SC-001" }, Facts(("Acme.Lib", version)), advisories);

        Assert.Equal(vulnerable, results.Any(r => r.Outcome == CheckOutcome.Fail));
    }

    [Fact]
    public void Intervals_FollowTheEventSequence()
    {
        static IList<(string, string)> Read(string events) => SourceReader.OsvIntervals(JsonDocument.Parse(events).RootElement);

        Assert.Equal([("0", "1.2.0"), ("2.0.0", "2.1.3")], Read("""[{"introduced":"0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"fixed":"2.1.3"}]"""));
        Assert.Equal([("1.0.0", "1.1.0"), ("2.0.0", null)], Read("""[{"introduced":"1.0.0"},{"fixed":"1.1.0"},{"introduced":"2.0.0"}]"""));
        // last_affected can't be stored as an inclusive bound, so the interval stays open (over-reports rather than misses)
        Assert.Equal([("1.0.0", null)], Read("""[{"introduced":"1.0.0"},{"last_affected":"1.4.0"}]"""));
    }

    [Fact]
    public async Task EveryInterval_IsStored_AsItsOwnRow()
    {
        using var harness = new GovernanceHarness();
        var folder = Directory.CreateTempSubdirectory("sp-osv-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(folder, "advisories", "osv"));
            await File.WriteAllTextAsync(Path.Combine(folder, "advisories", "osv", "GHSA-test-0001.json"), Record, TestContext.Current.CancellationToken);
            harness.AddSource("org", RuleSourceKind.LocalFolder, createdBy: "alice", location: folder);
            var service = harness.NewService();

            await service.CheckAsync("org", TestContext.Current.CancellationToken);
            // a second check updates the same rows instead of adding more
            await service.CheckAsync("org", TestContext.Current.CancellationToken);

            var rows = await harness.Db.Advisories.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
            Assert.Equal(3, rows.Count);
            Assert.Equal(["0", "2.0.0", "3.0.0"], rows.Select(r => r.Introduced).OrderBy(x => x, StringComparer.Ordinal));
            Assert.All(rows, r => Assert.True(r.Id.Length <= 128));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void AdvisoryKey_StaysWithinTheColumn_AndKeepsRangesApart()
    {
        var longName = new string('A', 200);
        var a = new Advisory { Id = "GHSA-x", PackageName = longName, Introduced = "1.0.0", Fixed = "1.1.0" };
        var b = new Advisory { Id = "GHSA-x", PackageName = longName, Introduced = "2.0.0", Fixed = "2.1.0" };

        Assert.True(RuleSourceService.AdvisoryKey(a).Length <= 128);
        Assert.NotEqual(RuleSourceService.AdvisoryKey(a), RuleSourceService.AdvisoryKey(b));
    }

    private static IDictionary<string, object> Facts(params (string Name, string Version)[] packages) => new Dictionary<string, object>
    {
        ["packages"] = packages.Select(p => (object)new Dictionary<string, object> { ["name"] = p.Name, ["version"] = p.Version }).ToList(),
    };
}

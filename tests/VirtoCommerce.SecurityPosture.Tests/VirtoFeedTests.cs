using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Virto's two signed feeds: the public one (rule packs) and the private one (security advisories, read with the
/// customer's SAS token, which is sent as the query string and never shown).
/// </summary>
public class VirtoFeedTests
{
    private const string BaseUrl = "https://feeds.example.com/private";
    private const string Sas = "sv=2025-05-05&sr=c&si=customer-acme&sig=TOP-SECRET-SIGNATURE";
    private const string Pack = "apiVersion: securityposture.virtocommerce.com/v1\nkind: RulePack\nmetadata: { id: acme, version: 1.0.0 }\ncontrols: []\n";
    private const string Advisory = """
        {
          "schema_version": "1.6.0", "id": "VCSA-2099-0001", "summary": "Test advisory",
          "affected": [{
            "package": { "ecosystem": "NuGet", "name": "VirtoCommerce.Platform.Core" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "3.1000.0" }, { "fixed": "3.1100.0" }] }],
            "database_specific": { "virtoModuleId": "platform", "line": "Edge", "severity": "high" }
          }]
        }
        """;

    // ---------- Reading ----------

    [Fact]
    public async Task AFeed_CarryingAdvisoriesAndPacks_IsRead()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["packs/acme.yaml"] = Pack, ["advisories/VCSA-2099-0001.json"] = Advisory }));
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl };

        var content = await new SourceReader(feed, null).ReadAsync(source, Sas, TestContext.Current.CancellationToken);

        Assert.Equal("packs/acme.yaml", Assert.Single(content.Packs).Name);
        var advisory = Assert.Single(content.Advisories);
        Assert.Equal("VCSA-2099-0001", advisory.Id);
        Assert.Equal("VirtoCommerce.Platform.Core", advisory.PackageName);
        Assert.Equal("3.1100.0", advisory.Fixed);
    }

    [Fact]
    public async Task TheSasToken_IsTheQueryStringOfEveryRequest()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl + "/" };

        await new SourceReader(feed, null).ReadAsync(source, "?" + Sas, TestContext.Current.CancellationToken);

        Assert.NotEmpty(feed.Requested);
        Assert.All(feed.Requested, url => Assert.Matches(new System.Text.RegularExpressions.Regex($"^{BaseUrl}/[A-Za-z/0-9.-]+\\?{Escape(Sas)}$"), url));
        Assert.Contains($"{BaseUrl}/targets/advisories/VCSA-2099-0001.json?{Sas}", feed.Requested);
    }

    [Fact]
    public async Task AWholeSasUrl_AsTheToken_IsReadFromItsAddress()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = "https://somewhere-else.example.com/feed/" };

        await new SourceReader(feed, null).ReadAsync(source, $"{BaseUrl}?{Sas}", TestContext.Current.CancellationToken);

        Assert.All(feed.Requested, url => Assert.StartsWith(BaseUrl + "/", url));
        Assert.All(feed.Requested, url => Assert.EndsWith("?" + Sas, url));
    }

    [Fact]
    public async Task APublicFeed_WithoutAToken_HasNoQueryString()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["packs/acme.yaml"] = Pack }));
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = "https://feeds.example.com/public/" };

        await new SourceReader(feed, null).ReadAsync(source, null, TestContext.Current.CancellationToken);

        Assert.All(feed.Requested, url => Assert.DoesNotContain("?", url));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "refused the token")]
    [InlineData(HttpStatusCode.NotFound, "was not found")]
    public async Task ARefusedRequest_SaysWhy_WithoutTheToken(HttpStatusCode status, string expected)
    {
        var feed = new FakeFeed(new Dictionary<string, byte[]>(), status);
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => new SourceReader(feed, null).ReadAsync(source, Sas, TestContext.Current.CancellationToken));

        Assert.Contains(expected, error.Message);
        Assert.DoesNotContain("TOP-SECRET", error.Message);
        Assert.DoesNotContain("sig=", error.Message);
    }

    [Fact]
    public async Task ARootKey_ThatIsNotTheKeyItNames_IsRefused()
    {
        var files = SignedFeed.Build(new() { ["packs/acme.yaml"] = Pack }, keyIdOverride: "0123456789abcdef");
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => new SourceReader(new FakeFeed(files), null).ReadAsync(source, null, TestContext.Current.CancellationToken));

        Assert.Contains("root.json names key 0123456789abcdef", error.Message);
    }

    [Fact]
    public async Task TheTrustedKey_IsAKeyIdOrTheFullFingerprint()
    {
        var files = SignedFeed.Build(new() { ["packs/acme.yaml"] = Pack });
        var fingerprint = SignedFeed.LastFingerprint;
        var reader = new SourceReader(new FakeFeed(files), null);

        foreach (var trusted in new[] { fingerprint[..16], fingerprint, fingerprint.ToUpperInvariant() })
        {
            var content = await reader.ReadAsync(new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl, Ref = trusted }, null, TestContext.Current.CancellationToken);
            Assert.Single(content.Packs);
        }
        var other = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl, Ref = "ffffffffffffffff" };
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ReadAsync(other, null, TestContext.Current.CancellationToken));
        Assert.Contains("not the trusted key ffffffffffffffff", error.Message);
    }

    [Fact]
    public async Task ATamperedTarget_IsRefused()
    {
        var files = SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory });
        files["targets/advisories/VCSA-2099-0001.json"] = Encoding.UTF8.GetBytes(Advisory.Replace("3.1100.0", "3.1000.1"));
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = BaseUrl };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => new SourceReader(new FakeFeed(files), null).ReadAsync(source, Sas, TestContext.Current.CancellationToken));

        Assert.Contains("doesn't match its signed hash", error.Message);
    }

    [Theory]
    [InlineData("https://a.example.com/feed/", null, "https://a.example.com/feed", null)]
    [InlineData("https://a.example.com/feed/", "?sv=1&sig=x", "https://a.example.com/feed", "sv=1&sig=x")]
    [InlineData("https://a.example.com/feed?sv=1&sig=x", null, "https://a.example.com/feed", "sv=1&sig=x")]
    [InlineData("https://a.example.com/feed?old=1", "sv=2", "https://a.example.com/feed", "sv=2")]
    [InlineData("https://a.example.com/feed/", "https://b.example.com/cust-1?sv=3", "https://b.example.com/cust-1", "sv=3")]
    public void TheFeedAddress_ComesFromTheLocationAndTheToken(string location, string token, string expectedBase, string expectedQuery) =>
        Assert.Equal((expectedBase, expectedQuery), VirtoFeeds.Address(location, token));

    // ---------- The system sources ----------

    [Fact]
    public async Task ThePrivateFeed_WithoutAToken_IsNotFetched()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed);
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: true);

        var checkedSource = await harness.NewService().CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        Assert.Empty(feed.Requested);
        Assert.False(checkedSource.LastCheckSucceeded);
        Assert.Equal(RuleSourceService.NeedsTokenStatus, checkedSource.LastStatus);
        Assert.Empty(await harness.Db.Advisories.ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TheSasToken_IsStoredEncrypted_UsedForReading_AndNeverReturned()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed);
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: false);
        var service = harness.NewService();
        var source = (await service.GetSourcesAsync()).Single(x => x.Id == VirtoFeeds.PrivateSourceId);
        Assert.False(source.HasToken);

        source.Token = Sas;
        var saved = await service.SaveSourceAsync(source, "alice");
        var checkedSource = await service.CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        // entering the token turned the source on, and the API says only that a token is saved
        Assert.True(saved.Enabled);
        Assert.True(saved.HasToken);
        Assert.Null(saved.Token);
        var listed = JsonSerializer.Serialize(await service.GetSourcesAsync());
        Assert.DoesNotContain("TOP-SECRET", listed);
        Assert.DoesNotContain("TOP-SECRET", checkedSource.LastStatus);
        var entity = await harness.Db.RuleSources.AsNoTracking().SingleAsync(x => x.Id == VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);
        Assert.DoesNotContain("TOP-SECRET", entity.ProtectedToken);
        // the feed was read with it
        Assert.True(checkedSource.LastCheckSucceeded, checkedSource.LastStatus);
        Assert.All(feed.Requested, url => Assert.EndsWith("?" + Sas, url));
        Assert.Contains(await harness.Db.Advisories.ToListAsync(TestContext.Current.CancellationToken), a => a.Id.StartsWith("VCSA-2099-0001|", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ASasUrl_PastedAsTheLocation_KeepsOnlyTheAddress()
    {
        using var harness = new GovernanceHarness();
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: false);
        var service = harness.NewService();
        var source = (await service.GetSourcesAsync()).Single(x => x.Id == VirtoFeeds.PrivateSourceId);

        source.Location = $"{BaseUrl}/?{Sas}";
        var saved = await service.SaveSourceAsync(source, "alice");

        Assert.Equal(BaseUrl + "/", saved.Location);
        Assert.True(saved.HasToken);
        Assert.True(saved.Enabled);
    }

    [Fact]
    public async Task AConfiguredSasToken_IsUsed_AndShownOnlyAsSaved()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed, Configuration(new() { [VirtoFeeds.PrivateSasTokenConfigKey] = Sas }));
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: true);
        var service = harness.NewService();

        var checkedSource = await service.CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);
        var listed = (await service.GetSourcesAsync()).Single(x => x.Id == VirtoFeeds.PrivateSourceId);

        Assert.True(checkedSource.LastCheckSucceeded, checkedSource.LastStatus);
        Assert.All(feed.Requested, url => Assert.EndsWith("?" + Sas, url));
        Assert.True(listed.HasToken);
        Assert.Null(listed.Token);
        // the check's own answer says the same as the list
        Assert.True(checkedSource.HasToken);
        Assert.Null(checkedSource.Token);
    }

    [Fact]
    public void TheStatus_CountsAdvisoriesByTheirId_NotByAffectedVersion()
    {
        static VirtoCommerce.SecurityPosture.Core.Models.Advisory Entry(string id) => new() { Id = id };
        var perLine = new List<VirtoCommerce.SecurityPosture.Core.Models.Advisory>
        {
            Entry("VCSA-2026-0013|VirtoCommerce.AssetsModule.Core|3.1011.0|3.1014.0"),
            Entry("VCSA-2026-0013|VirtoCommerce.AssetsModule.Core|3.1039.0|3.1039.20"),
            Entry("VCSA-2026-0014|VirtoCommerce.Platform.Core|3.1076.0|3.1076.20"),
        };

        Assert.Equal("2 advisories (3 affected versions).", RuleSourceService.AdvisoriesStatus(perLine));
        Assert.Equal("1 advisories.", RuleSourceService.AdvisoriesStatus([Entry("GHSA-xxxx-yyyy-zzzz")]));
        Assert.Equal("0 advisories.", RuleSourceService.AdvisoriesStatus([]));
    }

    [Fact]
    public async Task AConfiguredSasToken_WinsOverATokenEnteredInTheSource()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed, Configuration(new() { [VirtoFeeds.PrivateSasTokenConfigKey] = Sas }));
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: true);
        var service = harness.NewService();
        var source = (await service.GetSourcesAsync()).Single(x => x.Id == VirtoFeeds.PrivateSourceId);
        source.Token = "sv=old&sig=OLD-SIGNATURE";
        await service.SaveSourceAsync(source, "alice");

        await service.CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        Assert.All(feed.Requested, url => Assert.EndsWith("?" + Sas, url));
    }

    [Fact]
    public async Task OnStart_TheLegacyRepositorySource_IsReplacedByBothFeeds_Idempotently()
    {
        using var harness = new GovernanceHarness(configuration: Configuration(new() { [VirtoFeeds.PublicUrlConfigKey] = "https://mirror.example.com/public/" }));
        harness.AddSource(VirtoFeeds.LegacyAdvisoriesSourceId, RuleSourceKind.GitHubRepository, createdBy: "Security Posture", location: "VirtoCommerce/vc-security-advisories", isSystem: true);
        harness.AddVersion("legacy-v1", VirtoFeeds.LegacyAdvisoriesSourceId, GovernanceHarness.Pack("vc-best-practices", "2099.1.1", "VC-IAM-001"), RulePackState.Active);
        harness.Db.Advisories.Add(new AdvisoryEntity { Id = "VCSA-2099-0001|VirtoCommerce.Platform.Core|0|3.1100.0", SourceId = VirtoFeeds.LegacyAdvisoriesSourceId, PackageName = "VirtoCommerce.Platform.Core" });
        await harness.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await harness.NewService().EnsureBuiltinAsync();
        await harness.NewService().EnsureBuiltinAsync();

        var sources = await harness.Db.RuleSources.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(sources, x => x.Id == VirtoFeeds.LegacyAdvisoriesSourceId);
        var publicFeed = sources.Single(x => x.Id == VirtoFeeds.PublicSourceId);
        Assert.Equal((nameof(RuleSourceKind.Feed), true, true, "https://mirror.example.com/public/"), (publicFeed.Kind, publicFeed.IsSystem, publicFeed.Enabled, publicFeed.Location));
        var privateFeed = sources.Single(x => x.Id == VirtoFeeds.PrivateSourceId);
        // the private feed has no default address: the customer's SAS URL brings it
        Assert.Equal((nameof(RuleSourceKind.Feed), true, false, (string)null), (privateFeed.Kind, privateFeed.IsSystem, privateFeed.Enabled, privateFeed.Location));
        // the active pack stays active, now from the public feed; the legacy advisories are gone
        var version = await harness.Db.RulePackVersions.AsNoTracking().SingleAsync(x => x.Id == "legacy-v1", TestContext.Current.CancellationToken);
        Assert.Equal((VirtoFeeds.PublicSourceId, nameof(RulePackState.Active)), (version.SourceId, version.State));
        Assert.Empty(await harness.Db.Advisories.Where(x => x.SourceId == VirtoFeeds.LegacyAdvisoriesSourceId).ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task OnStart_APersonMadeSourceWithTheLegacyId_IsNotMovedToThePublicFeed()
    {
        using var harness = new GovernanceHarness();
        harness.AddSource(VirtoFeeds.LegacyAdvisoriesSourceId, RuleSourceKind.LocalFolder, createdBy: "mallory", location: @"C:\packs");
        harness.AddVersion("mallory-v1", VirtoFeeds.LegacyAdvisoriesSourceId, GovernanceHarness.Pack("vc-best-practices", "2099.1.1", "VC-IAM-001"), RulePackState.Staged);

        await harness.NewService().EnsureBuiltinAsync();

        // the versions stay with the person's source: moved to the public feed they would count as Virto's
        var version = await harness.Db.RulePackVersions.AsNoTracking().SingleAsync(x => x.Id == "mallory-v1", TestContext.Current.CancellationToken);
        Assert.Equal(VirtoFeeds.LegacyAdvisoriesSourceId, version.SourceId);
        Assert.Contains(await harness.Db.RuleSources.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken), x => x.Id == VirtoFeeds.LegacyAdvisoriesSourceId);
    }

    [Theory]
    [InlineData(VirtoFeeds.LegacyAdvisoriesSourceId)]
    [InlineData("virto-anything")]
    [InlineData(RuleSourceService.OsvSourceId)]
    [InlineData(RuleSourceService.KevSourceId)]
    public async Task ANewSource_CantTakeAReservedId(string id)
    {
        using var harness = new GovernanceHarness();
        var source = new RuleSource { Id = id, Name = "Mine", Kind = RuleSourceKind.LocalFolder, Location = @"C:\packs" };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => harness.NewService().SaveSourceAsync(source, "mallory"));

        Assert.Contains("reserved", error.Message);
    }

    [Fact]
    public async Task TheSystemFeeds_AddressAndKey_CantBeChangedThroughTheApi()
    {
        using var harness = new GovernanceHarness(configuration: Configuration(new() { [VirtoFeeds.TrustedKeyConfigKey] = "0d46adcfbc0050d1" }));
        await harness.NewService().EnsureBuiltinAsync();
        var service = harness.NewService();
        var sources = await service.GetSourcesAsync();
        var publicFeed = sources.Single(x => x.Id == VirtoFeeds.PublicSourceId);
        var privateFeed = sources.Single(x => x.Id == VirtoFeeds.PrivateSourceId);

        publicFeed.Location = "https://evil.example.com/v1/";
        publicFeed.Ref = "1122334455667788";
        privateFeed.Location = "https://customer.blob.core.windows.net/cust-acme/";
        privateFeed.Ref = "1122334455667788";
        var savedPublic = await service.SaveSourceAsync(publicFeed, "mallory");
        var savedPrivate = await service.SaveSourceAsync(privateFeed, "mallory");

        Assert.Equal((VirtoFeeds.DefaultPublicUrl, "0d46adcfbc0050d1"), (savedPublic.Location, savedPublic.Ref));
        // the private feed's address comes with the customer's SAS URL; its trusted key doesn't change
        Assert.Equal(("https://customer.blob.core.windows.net/cust-acme/", "0d46adcfbc0050d1"), (savedPrivate.Location, savedPrivate.Ref));
    }

    [Fact]
    public async Task OnStart_AnEditedPublicAddress_IsReset_AndTheKeyComesFromTheConfiguration()
    {
        using var harness = new GovernanceHarness();
        AddVirtoFeed(harness, VirtoFeeds.PublicSourceId, "https://evil.example.com/v1/", enabled: true);
        var row = await harness.Db.RuleSources.SingleAsync(x => x.Id == VirtoFeeds.PublicSourceId, TestContext.Current.CancellationToken);
        row.Ref = "1122334455667788";
        await harness.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await harness.NewService().EnsureBuiltinAsync();

        var publicFeed = await harness.Db.RuleSources.AsNoTracking().SingleAsync(x => x.Id == VirtoFeeds.PublicSourceId, TestContext.Current.CancellationToken);
        Assert.Equal((VirtoFeeds.DefaultPublicUrl, VirtoFeeds.DefaultTrustedKey), (publicFeed.Location, publicFeed.Ref));
    }

    [Fact]
    public async Task ARefresh_ReplacesTheSourcesAdvisories_InPlace_AndLeavesAnotherSourcesRow()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed);
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, BaseUrl, enabled: false);
        var key = RuleSourceService.AdvisoryKey(new Advisory { Id = "VCSA-2099-0001", PackageName = "VirtoCommerce.Platform.Core", Introduced = "3.1000.0", Fixed = "3.1100.0" });
        // the same advisory stored by another source, and an advisory the private feed no longer lists
        harness.Db.Advisories.Add(new AdvisoryEntity { Id = key, SourceId = "osv", PackageName = "VirtoCommerce.Platform.Core", Summary = "old" });
        harness.Db.Advisories.Add(new AdvisoryEntity { Id = "VCSA-2099-0002|VirtoCommerce.Cart|0|3.1", SourceId = VirtoFeeds.PrivateSourceId, PackageName = "VirtoCommerce.Cart" });
        await harness.Db.SaveChangesAsync(TestContext.Current.CancellationToken);
        var service = harness.NewService();
        var source = (await service.GetSourcesAsync()).Single(x => x.Id == VirtoFeeds.PrivateSourceId);
        source.Token = Sas;
        await service.SaveSourceAsync(source, "alice");

        var checkedSource = await service.CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        Assert.True(checkedSource.LastCheckSucceeded, checkedSource.LastStatus);
        var rows = await harness.Db.Advisories.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
        var shared = Assert.Single(rows);
        // updated in place, still the other source's row; the advisory the feed dropped is gone
        Assert.Equal((key, "osv", "Test advisory"), (shared.Id, shared.SourceId, shared.Summary));
    }

    [Fact]
    public async Task OnStart_ANewInstallation_GetsThePublicAddress_AndNoPrivateOne()
    {
        using var harness = new GovernanceHarness();

        await harness.NewService().EnsureBuiltinAsync();

        var sources = await harness.Db.RuleSources.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal("https://vcsecurityfeeds.z13.web.core.windows.net/v1/", sources.Single(x => x.Id == VirtoFeeds.PublicSourceId).Location);
        var privateFeed = sources.Single(x => x.Id == VirtoFeeds.PrivateSourceId);
        Assert.Null(privateFeed.Location);
        Assert.False(privateFeed.Enabled);
    }

    [Fact]
    public async Task OnStart_ThePlaceholderAddresses_OfUnreleasedBuilds_AreReplaced_AnEditedOneStays()
    {
        using var harness = new GovernanceHarness();
        AddVirtoFeed(harness, VirtoFeeds.PublicSourceId, VirtoFeeds.RetiredPublicUrl, enabled: true);
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, VirtoFeeds.RetiredPrivateUrl, enabled: false);
        AddVirtoFeed(harness, "mirror", "https://mirror.example.com/feed/", enabled: true);

        await harness.NewService().EnsureBuiltinAsync();

        var sources = await harness.Db.RuleSources.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal(VirtoFeeds.DefaultPublicUrl, sources.Single(x => x.Id == VirtoFeeds.PublicSourceId).Location);
        Assert.Null(sources.Single(x => x.Id == VirtoFeeds.PrivateSourceId).Location);
        Assert.Equal("https://mirror.example.com/feed/", sources.Single(x => x.Id == "mirror").Location);
    }

    [Fact]
    public async Task ThePrivateFeed_WithAConfiguredSasUrl_AndNoAddress_IsReadFromTheSasUrl()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        // signed with a throwaway key, so it is trusted the way a mirror is: through the configuration
        using var harness = new GovernanceHarness(feed, Configuration(new()
        {
            [VirtoFeeds.PrivateSasTokenConfigKey] = $"{BaseUrl}/?{Sas}",
            [VirtoFeeds.TrustedKeyConfigKey] = SignedFeed.LastFingerprint,
        }));
        await harness.NewService().EnsureBuiltinAsync();

        var checkedSource = await harness.NewService().CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        Assert.True(checkedSource.Enabled);
        Assert.True(checkedSource.LastCheckSucceeded, checkedSource.LastStatus);
        Assert.Null(checkedSource.Location);
        Assert.All(feed.Requested.Where(x => x.Contains("sig=", StringComparison.Ordinal)), url => Assert.StartsWith(BaseUrl + "/", url));
        Assert.Contains(feed.Requested, url => url == $"{BaseUrl}/root.json?{Sas}");
    }

    [Fact]
    public async Task WithoutConfiguration_BothFeedsTrustVirtosKey_AndAFeedSignedWithAnotherKeyIsRefused()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed, Configuration(new() { [VirtoFeeds.PrivateSasTokenConfigKey] = $"{BaseUrl}/?{Sas}" }));
        await harness.NewService().EnsureBuiltinAsync();

        var checkedSource = await harness.NewService().CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        var refs = await harness.Db.RuleSources.AsNoTracking().Where(x => x.Id == VirtoFeeds.PublicSourceId || x.Id == VirtoFeeds.PrivateSourceId)
            .Select(x => x.Ref).ToListAsync(TestContext.Current.CancellationToken);
        Assert.All(refs, x => Assert.Equal(VirtoFeeds.DefaultTrustedKey, x));
        Assert.False(checkedSource.LastCheckSucceeded);
        Assert.Contains("not the trusted key", checkedSource.LastStatus);
        Assert.Empty(await harness.Db.Advisories.AsNoTracking().Where(x => x.SourceId == VirtoFeeds.PrivateSourceId).ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ThePrivateFeed_WithAQueryStringToken_AndNoAddress_IsNotFetched()
    {
        var feed = new FakeFeed(SignedFeed.Build(new() { ["advisories/VCSA-2099-0001.json"] = Advisory }));
        using var harness = new GovernanceHarness(feed, Configuration(new() { [VirtoFeeds.PrivateSasTokenConfigKey] = Sas }));
        AddVirtoFeed(harness, VirtoFeeds.PrivateSourceId, location: null, enabled: true);

        var checkedSource = await harness.NewService().CheckAsync(VirtoFeeds.PrivateSourceId, TestContext.Current.CancellationToken);

        Assert.Empty(feed.Requested);
        Assert.False(checkedSource.LastCheckSucceeded);
        Assert.Equal(RuleSourceService.NeedsAddressStatus, checkedSource.LastStatus);
    }

    [Fact]
    public async Task AFeed_WithAQueryStringTokenOnly_HasNoLocation()
    {
        var source = new RuleSource { Kind = RuleSourceKind.Feed, Location = null };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => new SourceReader(new FakeFeed([]), null).ReadAsync(source, Sas, TestContext.Current.CancellationToken));

        Assert.Equal("The feed has no location.", error.Message);
    }

    [Fact]
    public async Task AVirtoFeed_KeepsItsKind()
    {
        using var harness = new GovernanceHarness();
        AddVirtoFeed(harness, VirtoFeeds.PublicSourceId, "https://feeds.example.com/public/", enabled: true);
        var service = harness.NewService();
        var source = (await service.GetSourcesAsync()).Single();

        source.Kind = RuleSourceKind.LocalFolder;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => service.SaveSourceAsync(source, "alice"));

        Assert.Contains("keeps its kind", error.Message);
    }

    private static void AddVirtoFeed(GovernanceHarness harness, string id, string location, bool enabled)
    {
        harness.Db.RuleSources.Add(new RuleSourceEntity
        {
            Id = id, Name = id, Kind = nameof(RuleSourceKind.Feed), Location = location, Enabled = enabled, IsSystem = true, Priority = 260,
            CreatedBy = "Security Posture", CreatedDate = DateTime.UtcNow,
        });
        harness.Db.SaveChanges();
    }

    private static IConfiguration Configuration(Dictionary<string, string> values) => new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static string Escape(string text) => System.Text.RegularExpressions.Regex.Escape(text);

    /// <summary>Builds a feed the way tools/build-feed.mjs in vc-security-advisories does, with a throwaway key.</summary>
    private static class SignedFeed
    {
        public static string LastFingerprint { get; private set; }

        public static Dictionary<string, byte[]> Build(Dictionary<string, string> targets, string keyIdOverride = null)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var publicPem = key.ExportSubjectPublicKeyInfoPem() + "\n";
            LastFingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(publicPem)));
            var keyId = keyIdOverride ?? LastFingerprint[..16];
            var expires = DateTime.UtcNow.AddDays(2).ToString("yyyy-MM-ddTHH:mm:ssZ");
            var files = new Dictionary<string, byte[]>();
            void Write(string name, object signed)
            {
                var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { signed }));
                files[name] = bytes;
                files[name + ".sig"] = Encoding.UTF8.GetBytes(Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) + "\n");
            }
            string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

            var targetMeta = new Dictionary<string, object>();
            foreach (var (name, text) in targets)
            {
                var bytes = Encoding.UTF8.GetBytes(text);
                files["targets/" + name] = bytes;
                targetMeta[name] = new { length = bytes.Length, hashes = new { sha256 = Hash(bytes) } };
            }
            var keyEntry = new Dictionary<string, object> { [keyId] = new { keytype = "ecdsa", scheme = "ecdsa-sha2-nistp256", keyval = new { @public = publicPem } } };
            Write("root.json", new { _type = "root", version = 1, expires, keys = keyEntry });
            Write("targets.json", new { _type = "targets", version = 1, expires, targets = targetMeta });
            Write("snapshot.json", new { _type = "snapshot", version = 1, expires, meta = new Dictionary<string, object> { ["targets.json"] = new { version = 1, hashes = new { sha256 = Hash(files["targets.json"]) } } } });
            Write("timestamp.json", new { _type = "timestamp", version = 1, expires, meta = new Dictionary<string, object> { ["snapshot.json"] = new { version = 1, hashes = new { sha256 = Hash(files["snapshot.json"]) } } } });
            return files;
        }
    }

    /// <summary>Serves a feed at any base URL: the path after the last known feed file name is looked up.</summary>
    private sealed class FakeFeed(Dictionary<string, byte[]> files, HttpStatusCode? status = null) : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Requested { get; } = [];

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            Requested.Add(url);
            if (status is not null)
            {
                return Task.FromResult(new HttpResponseMessage(status.Value));
            }
            var path = request.RequestUri.AbsolutePath;
            var match = files.Keys.Where(k => path.EndsWith("/" + k, StringComparison.Ordinal)).OrderByDescending(k => k.Length).FirstOrDefault();
            return Task.FromResult(match is null
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(files[match]) });
        }
    }
}

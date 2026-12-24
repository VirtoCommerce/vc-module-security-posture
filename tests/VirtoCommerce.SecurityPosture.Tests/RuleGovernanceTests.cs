using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Who may switch rules on: the person who configured a source can't also activate its packs, AutoActivate only works for
/// signed feeds, and an organization pack can't replace Virto's VC- controls.
/// </summary>
public class RuleGovernanceTests
{
    [Fact]
    public async Task Activation_ByTheSourcesConfigurer_IsRefused_ByAnotherPerson_IsAllowed()
    {
        using var harness = new GovernanceHarness();
        harness.AddSource("org", RuleSourceKind.LocalFolder, createdBy: "alice");
        harness.AddVersion("v1", "org", GovernanceHarness.Pack("acme-policies", "1.0.0", "ACME-001"), RulePackState.Staged);
        var service = harness.NewService();

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.ActivateAsync("v1", "Alice"));
        Assert.Contains("You configured this source; another person must activate its packs.", refused.Message);

        var activated = await service.ActivateAsync("v1", "bob");
        Assert.Equal(RulePackState.Active, activated.State);
    }

    [Fact]
    public async Task Activation_TheLastPersonToChangeTheSource_IsTheConfigurer()
    {
        using var harness = new GovernanceHarness();
        harness.AddSource("org", RuleSourceKind.GitHubRepository, createdBy: "alice", modifiedBy: "carol", location: "acme/rules", configuredBy: "carol");
        harness.AddVersion("v1", "org", GovernanceHarness.Pack("acme-policies", "1.0.0", "ACME-001"), RulePackState.Staged);
        var service = harness.NewService();

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ActivateAsync("v1", "carol"));
        var activated = await service.ActivateAsync("v1", "alice");
        Assert.Equal(RulePackState.Active, activated.State);
    }

    [Fact]
    public async Task Activation_AfterABackgroundCheck_StillRefusesTheConfigurer()
    {
        // every check saves the source row, and the platform stamps the check's account on ModifiedBy
        using var harness = new GovernanceHarness();
        harness.AddSource("org", RuleSourceKind.LocalFolder, createdBy: "alice", modifiedBy: "system:SecurityPosture.FeedCheck", configuredBy: "alice");
        harness.AddVersion("v1", "org", GovernanceHarness.Pack("acme-policies", "1.0.0", "ACME-001"), RulePackState.Staged);
        var service = harness.NewService();

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ActivateAsync("v1", "alice"));
        Assert.Equal(RulePackState.Active, (await service.ActivateAsync("v1", "bob")).State);
    }

    [Fact]
    public async Task CustomRule_ItsAuthor_CantActivateIt()
    {
        using var harness = new GovernanceHarness();
        harness.AddSource(RuleSourceService.CustomSourceId, RuleSourceKind.LocalFolder, createdBy: "Security Posture");
        harness.AddVersion("c1", RuleSourceService.CustomSourceId, GovernanceHarness.Pack(RuleSourceService.CustomPackId, "1.0.0", "CUSTOM-001"),
            RulePackState.Staged, createdBy: "dave");
        var service = harness.NewService();

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.ActivateAsync("c1", "dave"));
        Assert.Contains("You wrote this custom rule", refused.Message);
        Assert.Equal(RulePackState.Active, (await service.ActivateAsync("c1", "erin")).State);
    }

    [Fact]
    public async Task AutoActivate_OnALocalFolder_StagesInsteadOfActivating_AndSaysSo()
    {
        using var harness = new GovernanceHarness();
        var folder = Directory.CreateTempSubdirectory("sp-governance-").FullName;
        try
        {
            await File.WriteAllTextAsync(Path.Combine(folder, "acme.yaml"), GovernanceHarness.Pack("acme-policies", "1.0.0", "ACME-001"), TestContext.Current.CancellationToken);
            harness.AddSource("org", RuleSourceKind.LocalFolder, createdBy: "alice", location: folder, autoActivate: true);
            var service = harness.NewService();

            var checkedSource = await service.CheckAsync("org", TestContext.Current.CancellationToken);

            var version = await harness.Db.RulePackVersions.SingleAsync(x => x.SourceId == "org", TestContext.Current.CancellationToken);
            Assert.Equal(nameof(RulePackState.Staged), version.State);
            Assert.Contains("auto-activation applies to Virto's own feeds only", checkedSource.LastStatus, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task VirtosPack_FromAFolder_ListsItsVcControlsAsIgnored_NotAsAddedOrChanged()
    {
        using var harness = new GovernanceHarness();
        var folder = Directory.CreateTempSubdirectory("sp-governance-").FullName;
        try
        {
            harness.AddSource(RuleSourceService.BuiltinSourceId, RuleSourceKind.Builtin, createdBy: "Security Posture", priority: 100);
            harness.AddVersion("b1", RuleSourceService.BuiltinSourceId, GovernanceHarness.Pack("vc-best-practices", "1.0.0", "VC-IAM-001"), RulePackState.Active);
            await File.WriteAllTextAsync(Path.Combine(folder, "vc.yaml"),
                GovernanceHarness.Pack("vc-best-practices", "2099.1.1", "VC-IAM-001", "VC-IAM-010", title: "Folder copy"), TestContext.Current.CancellationToken);
            harness.AddSource("folder", RuleSourceKind.LocalFolder, createdBy: "alice", location: folder);
            var service = harness.NewService();

            await service.CheckAsync("folder", TestContext.Current.CancellationToken);

            var version = await harness.Db.RulePackVersions.SingleAsync(x => x.SourceId == "folder", TestContext.Current.CancellationToken);
            var diff = Json.Read<PackDiff>(version.DiffJson);
            Assert.Equal(["VC-IAM-001", "VC-IAM-010"], diff.Ignored.Order());
            Assert.Empty(diff.Added);
            Assert.Empty(diff.Changed);
            Assert.Empty(diff.Removed);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Theory]
    [InlineData("builtin", RuleSourceKind.Builtin, false, false, null, true)]
    [InlineData(VirtoFeeds.PublicSourceId, RuleSourceKind.Feed, true, true, null, true)]
    [InlineData(VirtoFeeds.PrivateSourceId, RuleSourceKind.Feed, true, true, "0d46adcfbc0050d1", true)]
    [InlineData(VirtoFeeds.PrivateSourceId, RuleSourceKind.Feed, true, true, null, false)]
    [InlineData(VirtoFeeds.PublicSourceId, RuleSourceKind.Feed, false, true, null, false)]
    // a feed a person added is never trusted, signed or not: anyone who can add a source can sign a feed of their own
    [InlineData("acme-feed", RuleSourceKind.Feed, true, false, "0d46adcfbc0050d1", false)]
    [InlineData("s", RuleSourceKind.LocalFolder, true, false, null, false)]
    [InlineData("s", RuleSourceKind.GitHubRepository, true, false, null, false)]
    public void AutoActivation_AppliesToBuiltinAndVirtosOwnFeedsOnly(string id, RuleSourceKind kind, bool autoActivate, bool isSystem, string pinnedKey, bool expected)
    {
        var source = new RuleSource { Id = id, Kind = kind, AutoActivate = autoActivate, IsSystem = isSystem, Ref = pinnedKey, Location = "VirtoCommerce/security-posture-rules" };
        Assert.Equal(expected, RuleSourceService.AutoActivationApplies(source));
    }

    [Fact]
    public async Task OrganizationPack_CantOverrideAVirtoControl_ButVirtosOwnRepositoryCan()
    {
        using var harness = new GovernanceHarness();
        harness.AddSource(RuleSourceService.BuiltinSourceId, RuleSourceKind.Builtin, createdBy: "Security Posture", priority: 100);
        harness.AddSource("org", RuleSourceKind.LocalFolder, createdBy: "alice", priority: 200);
        harness.AddSource("acme-gh", RuleSourceKind.GitHubRepository, createdBy: "alice", priority: 300, location: "acme/rules");
        harness.AddVersion("b1", RuleSourceService.BuiltinSourceId, GovernanceHarness.Pack("vc-test", "1.0.0", "VC-TEST-001", title: "Virto"), RulePackState.Active);
        harness.AddVersion("o1", "org", GovernanceHarness.Pack("acme-local", "1.0.0", "VC-TEST-001", "ACME-001", title: "Acme local"), RulePackState.Active);
        harness.AddVersion("g1", "acme-gh", GovernanceHarness.Pack("acme-gh", "1.0.0", "VC-TEST-001", title: "Acme GitHub"), RulePackState.Active);
        var registry = harness.NewRegistry();

        var controls = await registry.GetActiveControlsAsync();

        var virto = Assert.Single(controls, c => c.Id == "VC-TEST-001");
        Assert.Equal("Virto", virto.Title);
        Assert.Equal(RuleSourceService.BuiltinSourceId, virto.SourceId);
        Assert.Contains(controls, c => c.Id == "ACME-001");

        // Virto's own GitHub organization may ship a newer VC- control; the registry picks it up once the cache is expired
        harness.AddSource("vc-gh", RuleSourceKind.GitHubRepository, createdBy: "alice", priority: 400, location: "virtocommerce/security-posture-rules");
        harness.AddVersion("v1", "vc-gh", GovernanceHarness.Pack("vc-gh", "1.0.0", "VC-TEST-001", title: "Virto GitHub"), RulePackState.Active);
        registry.Invalidate();

        Assert.Equal("Virto GitHub", (await registry.GetControlAsync("VC-TEST-001")).Title);
    }

    [Fact]
    public async Task VirtosPack_ActiveFromAFolder_FallsBackToTheBuiltInControls()
    {
        // the folder's version superseded the built-in one; its VC- controls are skipped, but Virto's controls must keep running
        using var harness = new GovernanceHarness();
        harness.AddSource(RuleSourceService.BuiltinSourceId, RuleSourceKind.Builtin, createdBy: "Security Posture", priority: 100);
        harness.AddSource("folder", RuleSourceKind.LocalFolder, createdBy: "alice", priority: 200);
        harness.AddVersion("f1", "folder", GovernanceHarness.Pack("vc-best-practices", "2099.1.1", "VC-IAM-001", title: "Folder copy"), RulePackState.Active);
        var registry = harness.NewRegistry();

        var control = await registry.GetControlAsync("VC-IAM-001");

        Assert.NotNull(control);
        Assert.NotEqual("Folder copy", control.Title);
        Assert.Equal(RuleSourceService.BuiltinSourceId, control.SourceId);
    }

    [Theory]
    [InlineData("builtin", nameof(RuleSourceKind.Builtin), null, false, null, true)]
    [InlineData(VirtoFeeds.PublicSourceId, nameof(RuleSourceKind.Feed), "https://vcsecurityfeeds.z13.web.core.windows.net/v1/", true, null, true)]
    [InlineData(VirtoFeeds.PrivateSourceId, nameof(RuleSourceKind.Feed), "https://x.blob.core.windows.net/cust-acme/", true, "0d46adcfbc0050d1", true)]
    [InlineData(VirtoFeeds.PrivateSourceId, nameof(RuleSourceKind.Feed), "https://evil.example.com/", true, null, false)]
    [InlineData("acme-feed", nameof(RuleSourceKind.Feed), "https://feeds.example.com", false, "0d46adcfbc0050d1", false)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, null, true)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, "main", true)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, "v2026.12.18", true)]
    // a commit id or a pull request ref: GitHub serves commits pushed to forks through the repository too
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, "6f1cf129bd7cea5e05cdf657dd9af19dccf53b4e", false)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, "6f1cf12", false)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerce/security-posture-rules", false, "refs/pull/12/head", false)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "acme/VirtoCommerce", false, null, false)]
    [InlineData("s", nameof(RuleSourceKind.GitHubRepository), "VirtoCommerceFork/rules", false, null, false)]
    [InlineData("s", nameof(RuleSourceKind.LocalFolder), "VirtoCommerce/rules", false, null, false)]
    public void OnlyVirtosSources_MayDefineVcControls(string id, string kind, string location, bool isSystem, string pinnedKey, bool expected) =>
        Assert.Equal(expected, ControlRegistry.MayDefineVirtoControls(id, kind, location, isSystem, pinnedKey));
}

/// <summary>A rule source service and control registry over one in-memory database.</summary>
internal sealed class GovernanceHarness : IDisposable
{
    private readonly ServiceProvider _provider;

    public GovernanceHarness(IHttpClientFactory http = null, IConfiguration configuration = null)
    {
        var name = Guid.NewGuid().ToString("N");
        var services = new ServiceCollection();
        services.AddDbContext<SecurityPostureDbContext>(o => o.UseInMemoryDatabase(name));
        services.AddTransient(_ => new SourceReader(http, null));
        if (configuration is not null)
        {
            services.AddSingleton(configuration);
        }
        _provider = services.BuildServiceProvider();
        Db = new SecurityPostureDbContext(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(name).Options);
    }

    public SecurityPostureDbContext Db { get; }

    public void AddSource(string id, RuleSourceKind kind, string createdBy, string modifiedBy = null, string location = null, bool autoActivate = false, int priority = 200,
        string configuredBy = null, bool isSystem = false)
    {
        Db.RuleSources.Add(new RuleSourceEntity
        {
            Id = id, Name = id, Kind = kind.ToString(), Location = location, Enabled = true, AutoActivate = autoActivate, Priority = priority, IsSystem = isSystem,
            CreatedBy = createdBy, CreatedDate = DateTime.UtcNow, ModifiedBy = modifiedBy, ConfiguredBy = configuredBy,
        });
        Db.SaveChanges();
    }

    public void AddVersion(string id, string sourceId, string content, RulePackState state, string createdBy = "Security Posture")
    {
        var pack = RulePackParser.Parse(content);
        Db.RulePackVersions.Add(new RulePackVersionEntity
        {
            Id = id, SourceId = sourceId, SourceName = sourceId, PackId = pack.Id, Version = pack.Version, Title = pack.Title, Sha256 = pack.Sha256,
            ControlCount = pack.Controls.Count, Content = content, State = state.ToString(), CreatedBy = createdBy, CreatedDate = DateTime.UtcNow,
        });
        Db.SaveChanges();
    }

    public ControlRegistry NewRegistry() =>
        new(_provider.GetRequiredService<IServiceScopeFactory>(), new TestPlatformMemoryCache(), NullLogger<ControlRegistry>.Instance);

    public RuleSourceService NewService() =>
        new(Db, NewRegistry(), new EphemeralDataProtectionProvider(), _provider, new NoEvents(), new TestClock(), NullLogger<RuleSourceService>.Instance);

    public static string Pack(string id, string version, params string[] controlIds) => Pack(id, version, controlIds, null);

    public static string Pack(string id, string version, string controlId, string title) => Pack(id, version, [controlId], title);

    public static string Pack(string id, string version, string controlId1, string controlId2, string title) => Pack(id, version, [controlId1, controlId2], title);

    private static string Pack(string id, string version, IEnumerable<string> controlIds, string title)
    {
        var controls = string.Concat(controlIds.Select(c => $"""
              - id: {c}
                title: {title ?? c}
                category: ApplicationHardening
                severity: medium
                check:
                  facts: [platform]
                  cel: 'true'

            """));
        return $"""
            apiVersion: securityposture.virtocommerce.com/v1
            kind: RulePack
            metadata:
              id: {id}
              version: {version}
              title: {id}
              publisher: Test
            controls:
            {controls}
            """;
    }

    public void Dispose()
    {
        Db.Dispose();
        _provider.Dispose();
    }

    private sealed class NoEvents : IEventPublisher
    {
        public Task Publish<TEvent>(TEvent @event, CancellationToken cancellationToken = default) where TEvent : IEvent => Task.CompletedTask;
    }

    private sealed class TestClock : ISecurityPostureClock
    {
        public DateTime UtcNow => DateTime.UtcNow;
    }

    /// <summary>The platform cache contract over a plain memory cache.</summary>
    private sealed class TestPlatformMemoryCache : IPlatformMemoryCache
    {
        private readonly MemoryCache _cache = new(new MemoryCacheOptions());
        public MemoryCacheEntryOptions GetDefaultCacheEntryOptions() => new();
        public ICacheEntry CreateEntry(object key) => _cache.CreateEntry(key);
        public void Remove(object key) => _cache.Remove(key);
        public bool TryGetValue(object key, out object value) => _cache.TryGetValue(key, out value);
        public void Dispose() => _cache.Dispose();
    }
}

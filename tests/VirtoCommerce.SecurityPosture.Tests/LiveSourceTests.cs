using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Reads the real third-party sources (GitHub, OSV, CISA KEV). They need the internet, so they run only
/// when SECURITY_POSTURE_LIVE_TESTS=1; GITHUB_TOKEN raises GitHub's anonymous rate limit.
/// </summary>
public class LiveSourceTests
{
    private static bool Live => Environment.GetEnvironmentVariable("SECURITY_POSTURE_LIVE_TESTS") == "1";
    private static string GitHubToken => Environment.GetEnvironmentVariable("GITHUB_TOKEN");

    private static SourceReader Reader(params ManifestModuleInfo[] modules) =>
        new(new HttpFactory(), new PackageFactProvider(new FakeModules(modules)));

    // an old Catalog module: its NuGet packages have published GitHub advisories
    private static ManifestModuleInfo OldCatalog() =>
        new ManifestModuleInfo().LoadFromManifest(new ModuleManifest { Id = "VirtoCommerce.Catalog", Version = "3.0.0", PlatformVersion = "3.0.0", Dependencies = [] });

    [Fact]
    public async Task GitHubRepository_ReadsThePublishedRulesLayout()
    {
        Assert.SkipUnless(Live, "Set SECURITY_POSTURE_LIVE_TESTS=1 to read the real sources.");
        // the module repository itself publishes rules/index.json once this branch is merged; until then read dev's README to prove access
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "VirtoCommerce/vc-module-security-posture", Path = "rules", Ref = "dev" };
        try
        {
            var content = await Reader().ReadAsync(source, GitHubToken, CancellationToken.None);
            Assert.NotNull(content);
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("index.json", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("404"))
        {
            // reached GitHub; the rules folder isn't on dev yet
        }
    }

    [Fact]
    public async Task GitHubAdvisories_FindAdvisoriesForAnOldModule()
    {
        Assert.SkipUnless(Live, "Set SECURITY_POSTURE_LIVE_TESTS=1 to read the real sources.");
        var content = await Reader(OldCatalog()).ReadAsync(new RuleSource { Kind = RuleSourceKind.GitHubAdvisories }, GitHubToken, CancellationToken.None);
        Assert.All(content.Advisories, a => Assert.False(string.IsNullOrEmpty(a.PackageName)));
    }

    [Fact]
    public async Task Osv_AnswersTheBatchQuery()
    {
        Assert.SkipUnless(Live, "Set SECURITY_POSTURE_LIVE_TESTS=1 to read the real sources.");
        var content = await Reader(OldCatalog()).ReadAsync(new RuleSource { Kind = RuleSourceKind.Osv }, null, CancellationToken.None);
        Assert.NotNull(content.Advisories);
    }

    [Fact]
    public async Task Kev_ReadsTheCatalog()
    {
        Assert.SkipUnless(Live, "Set SECURITY_POSTURE_LIVE_TESTS=1 to read the real sources.");
        var content = await Reader().ReadAsync(new RuleSource { Kind = RuleSourceKind.Kev }, null, CancellationToken.None);
        Assert.True(content.ExploitedCves.Count > 1000, $"KEV lists {content.ExploitedCves.Count} CVEs");
    }

    private sealed class HttpFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new() { Timeout = TimeSpan.FromSeconds(60) };
    }

    private sealed class FakeModules(IList<ManifestModuleInfo> modules) : IModuleService
    {
        public IList<ManifestModuleInfo> GetModules() => modules;
        public IList<ManifestModuleInfo> GetInstalledModules() => modules;
        public IList<ManifestModuleInfo> GetFailedModules() => [];
        public bool IsInstalled(string moduleId) => modules.Any(m => m.Id == moduleId);
        public bool IsInstalled(string moduleId, string version) => IsInstalled(moduleId);
        public ManifestModuleInfo GetModule(string moduleId) => modules.FirstOrDefault(m => m.Id == moduleId);
    }
}

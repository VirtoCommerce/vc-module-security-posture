using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>A GitHub repository source finds its index.json at the given folder, or at the root and then rules/ when none is given.</summary>
public class GitHubSourceReaderTests
{
    private const string Pack = "apiVersion: securityposture.virtocommerce.com/v1\nkind: RulePack\nmetadata: { id: acme, version: 1.0.0 }\ncontrols: []\n";

    [Theory]
    [InlineData(null, new[] { "rules/index.json", "rules/packs/acme.yaml" })]
    [InlineData("", new[] { "rules/index.json", "rules/packs/acme.yaml" })]
    public async Task NoFolder_AndNoIndexAtTheRoot_ReadsTheRulesFolder(string path, string[] files)
    {
        var github = new FakeGitHub(files.ToDictionary(f => f, f => f.EndsWith(".json") ? """{"packs":["packs/acme.yaml"]}""" : Pack));
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "acme/rules", Path = path, Ref = "main" };

        var content = await new SourceReader(github, null).ReadAsync(source, null, TestContext.Current.CancellationToken);

        Assert.Equal("packs/acme.yaml", Assert.Single(content.Packs).Name);
        // a public repository (no token) is read from raw.githubusercontent.com: no API rate limit
        Assert.Equal("https://raw.githubusercontent.com/acme/rules/main/index.json", github.Requested[0]);
        Assert.Equal("https://raw.githubusercontent.com/acme/rules/main/rules/index.json", github.Requested[1]);
    }

    [Fact]
    public async Task NoFolder_IndexAtTheRoot_IsUsed()
    {
        var github = new FakeGitHub(new() { ["index.json"] = """{"packs":["acme.yaml"]}""", ["acme.yaml"] = Pack });
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "acme/rules" };

        var content = await new SourceReader(github, null).ReadAsync(source, null, TestContext.Current.CancellationToken);

        Assert.Single(content.Packs);
        // the rules folder isn't asked for; without a branch the default one (HEAD) is read
        Assert.Equal(["https://raw.githubusercontent.com/acme/rules/HEAD/index.json", "https://raw.githubusercontent.com/acme/rules/HEAD/acme.yaml"], github.Requested);
    }

    [Fact]
    public async Task WithAToken_TheApiIsUsed()
    {
        var github = new FakeGitHub(new() { ["index.json"] = """{"packs":["acme.yaml"]}""", ["acme.yaml"] = Pack });
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "acme/rules", Ref = "main" };

        await new SourceReader(github, null).ReadAsync(source, "token", TestContext.Current.CancellationToken);

        Assert.Equal("https://api.github.com/repos/acme/rules/contents/index.json?ref=main", github.Requested[0]);
    }

    [Fact]
    public async Task AGivenFolder_WithoutAnIndex_SaysWhatWasMissing()
    {
        var github = new FakeGitHub(new() { ["rules/index.json"] = "{}" });
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "acme/rules", Path = "policies" };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => new SourceReader(github, null).ReadAsync(source, null, TestContext.Current.CancellationToken));

        Assert.StartsWith("policies/index.json was not found in acme/rules", error.Message);
    }

    private sealed class FakeGitHub(Dictionary<string, string> files) : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Requested { get; } = [];

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            Requested.Add(url);
            // api.github.com/repos/{owner}/{repo}/contents/{path} or raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}
            var absolute = Uri.UnescapeDataString(request.RequestUri.AbsolutePath);
            var path = request.RequestUri.Host == "raw.githubusercontent.com"
                ? string.Join('/', absolute.TrimStart('/').Split('/').Skip(3))
                : absolute.Split("/contents/", 2)[1];
            return Task.FromResult(files.TryGetValue(path, out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}

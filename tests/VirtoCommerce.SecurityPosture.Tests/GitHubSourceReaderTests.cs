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
        Assert.Contains("contents/index.json?ref=main", github.Requested[0]);
        Assert.Contains("contents/rules/index.json?ref=main", github.Requested[1]);
    }

    [Fact]
    public async Task NoFolder_IndexAtTheRoot_IsUsed()
    {
        var github = new FakeGitHub(new() { ["index.json"] = """{"packs":["acme.yaml"]}""", ["acme.yaml"] = Pack });
        var source = new RuleSource { Kind = RuleSourceKind.GitHubRepository, Location = "acme/rules" };

        var content = await new SourceReader(github, null).ReadAsync(source, null, TestContext.Current.CancellationToken);

        Assert.Single(content.Packs);
        Assert.DoesNotContain(github.Requested, u => u.Contains("contents/rules/"));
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
            var path = Uri.UnescapeDataString(request.RequestUri.AbsolutePath).Split("/contents/", 2)[1];
            return Task.FromResult(files.TryGetValue(path, out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}

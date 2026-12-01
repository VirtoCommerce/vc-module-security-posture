using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Services;

namespace VirtoCommerce.SecurityPosture.Data.Sources;

public class SourceContent
{
    public IList<(string Name, string Content)> Packs { get; } = new List<(string, string)>();
    public IList<Advisory> Advisories { get; } = new List<Advisory>();
    public ISet<string> ExploitedCves { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
}

/// <summary>Reads rule packs and advisories from every supported kind of source.</summary>
public class SourceReader(IHttpClientFactory httpClientFactory, PackageFactProvider packages)
{
    public const string HttpClientName = "SecurityPosture.Sources";
    private const string UserAgent = "VirtoCommerce-SecurityPosture";

    public async Task<SourceContent> ReadAsync(RuleSource source, string token, CancellationToken cancellationToken)
    {
        var content = new SourceContent();
        switch (source.Kind)
        {
            case RuleSourceKind.Builtin:
                content.Packs.Add(("vc-best-practices.yaml", RuleSourceService.ReadEmbedded("vc-best-practices.yaml")));
                break;
            case RuleSourceKind.LocalFolder:
                ReadFolder(source.Location, content);
                break;
            case RuleSourceKind.Feed:
                await ReadFeedAsync(source, content, cancellationToken);
                break;
            case RuleSourceKind.GitHubRepository:
                await ReadGitHubRepositoryAsync(source, token, content, cancellationToken);
                break;
            case RuleSourceKind.GitHubAdvisories:
                await ReadGitHubAdvisoriesAsync(token, content, cancellationToken);
                break;
            case RuleSourceKind.Osv:
                await ReadOsvAsync(source, content, cancellationToken);
                break;
            case RuleSourceKind.Kev:
                await ReadKevAsync(source, content, cancellationToken);
                break;
        }
        return content;
    }

    private static void ReadFolder(string folder, SourceContent content)
    {
        if (string.IsNullOrEmpty(folder))
        {
            return;
        }
        if (!Directory.Exists(folder))
        {
            throw new InvalidOperationException($"Folder {folder} doesn't exist on the platform server.");
        }
        var packFolder = Directory.Exists(Path.Combine(folder, "packs")) ? Path.Combine(folder, "packs") : folder;
        foreach (var file in Directory.EnumerateFiles(packFolder, "*.y*ml").OrderBy(f => f))
        {
            content.Packs.Add((Path.GetFileName(file), File.ReadAllText(file)));
        }
        var osvFolder = Path.Combine(folder, "advisories", "osv");
        if (Directory.Exists(osvFolder))
        {
            foreach (var file in Directory.EnumerateFiles(osvFolder, "*.json"))
            {
                AddOsvRecord(File.ReadAllText(file), content.Advisories, null);
            }
        }
    }

    // ---------- Signed feed (TUF roles, ECDSA P-256 detached signatures) ----------

    private async Task ReadFeedAsync(RuleSource source, SourceContent content, CancellationToken cancellationToken)
    {
        async Task<byte[]> Get(string relative)
        {
            if (source.Location.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                using var client = Client(null);
                return await client.GetByteArrayAsync(source.Location.TrimEnd('/') + "/" + relative, cancellationToken);
            }
            return await File.ReadAllBytesAsync(Path.Combine(source.Location, relative.Replace('/', Path.DirectorySeparatorChar)), cancellationToken);
        }

        var rootBytes = await Get("root.json");
        var root = JsonDocument.Parse(rootBytes).RootElement.GetProperty("signed");
        var key = root.GetProperty("keys").EnumerateObject().First();
        if (!string.IsNullOrEmpty(source.Ref) && !string.Equals(source.Ref, key.Name, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"The feed is signed with key {key.Name}, not the trusted key {source.Ref}. Nothing was imported.");
        }
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(key.Value.GetProperty("keyval").GetProperty("public").GetString());

        var files = new Dictionary<string, byte[]>();
        foreach (var name in new[] { "root.json", "timestamp.json", "snapshot.json", "targets.json" })
        {
            var bytes = name == "root.json" ? rootBytes : await Get(name);
            var signature = Convert.FromBase64String(Encoding.UTF8.GetString(await Get(name + ".sig")).Trim());
            if (!ecdsa.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                throw new InvalidOperationException($"The signature of {name} is not valid. Nothing was imported.");
            }
            var expires = JsonDocument.Parse(bytes).RootElement.GetProperty("signed").GetProperty("expires").GetDateTime();
            if (expires < DateTime.UtcNow)
            {
                throw new InvalidOperationException($"{name} expired on {expires:yyyy-MM-dd}. Nothing was imported.");
            }
            files[name] = bytes;
        }
        string Hash(byte[] b) => Convert.ToHexStringLower(SHA256.HashData(b));
        string Expected(string file, string meta, string entry) =>
            JsonDocument.Parse(files[file]).RootElement.GetProperty("signed").GetProperty("meta").GetProperty(entry).GetProperty("hashes").GetProperty("sha256").GetString();
        if (Expected("timestamp.json", "meta", "snapshot.json") != Hash(files["snapshot.json"])) throw new InvalidOperationException("snapshot.json doesn't match the timestamp.");
        if (Expected("snapshot.json", "meta", "targets.json") != Hash(files["targets.json"])) throw new InvalidOperationException("targets.json doesn't match the snapshot.");

        foreach (var target in JsonDocument.Parse(files["targets.json"]).RootElement.GetProperty("signed").GetProperty("targets").EnumerateObject())
        {
            var bytes = await Get("targets/" + target.Name);
            if (Hash(bytes) != target.Value.GetProperty("hashes").GetProperty("sha256").GetString())
            {
                throw new InvalidOperationException($"{target.Name} doesn't match its signed hash. Nothing was imported.");
            }
            var text = Encoding.UTF8.GetString(bytes);
            if (target.Name.StartsWith("packs/", StringComparison.Ordinal)) content.Packs.Add((target.Name, text));
            else if (target.Name.StartsWith("advisories/", StringComparison.Ordinal)) AddOsvRecord(text, content.Advisories, null);
        }
    }

    // ---------- GitHub repository: index.json lists packs and OSV advisories ----------

    private async Task ReadGitHubRepositoryAsync(RuleSource source, string token, SourceContent content, CancellationToken cancellationToken)
    {
        using var client = Client(token);
        var basePath = string.IsNullOrWhiteSpace(source.Path) ? "" : source.Path.Trim('/') + "/";
        async Task<string> Raw(string path)
        {
            var url = $"https://api.github.com/repos/{source.Location}/contents/{basePath}{path}" + (string.IsNullOrEmpty(source.Ref) ? "" : $"?ref={Uri.EscapeDataString(source.Ref)}");
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.ParseAdd("application/vnd.github.raw+json");
            using var response = await client.SendAsync(request, cancellationToken);
            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                throw new InvalidOperationException($"{basePath}{path} was not found in {source.Location}" + (string.IsNullOrEmpty(source.Ref) ? " on the default branch" : $" on {source.Ref}") + ". Check the folder and the branch" + (token is null ? "; if the repository is private, add a token with read access to its contents." : "."));
            }
            if ((int)response.StatusCode is 401 or 403)
            {
                throw new InvalidOperationException($"GitHub refused access to {source.Location} ({(int)response.StatusCode}). Check the token or the rate limit.");
            }
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadAsStringAsync(cancellationToken);
        }

        using var index = JsonDocument.Parse(await Raw("index.json"));
        if (index.RootElement.TryGetProperty("packs", out var packs))
        {
            foreach (var p in packs.EnumerateArray().Select(x => x.GetString()).Where(x => x is not null))
            {
                content.Packs.Add((p, await Raw(p)));
            }
        }
        if (index.RootElement.TryGetProperty("advisories", out var advisories))
        {
            foreach (var a in advisories.EnumerateArray().Select(x => x.GetString()).Where(x => x is not null))
            {
                AddOsvRecord(await Raw(a), content.Advisories, null);
            }
        }
    }

    // ---------- GitHub Advisory Database (REST /advisories, ecosystem nuget) ----------

    private async Task ReadGitHubAdvisoriesAsync(string token, SourceContent content, CancellationToken cancellationToken)
    {
        var installed = await InstalledPackagesAsync(cancellationToken);
        using var client = Client(token);
        foreach (var batch in installed.Keys.Where(n => !n.StartsWith("runtime.", StringComparison.OrdinalIgnoreCase)).Chunk(25))
        {
            var url = "https://api.github.com/advisories?ecosystem=nuget&per_page=100&affects=" + Uri.EscapeDataString(string.Join(",", batch));
            using var response = await client.GetAsync(url, cancellationToken);
            if ((int)response.StatusCode is 401 or 403 or 429)
            {
                throw new InvalidOperationException($"GitHub refused the advisory query ({(int)response.StatusCode}); add a token to raise the rate limit.");
            }
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            foreach (var advisory in doc.RootElement.EnumerateArray())
            {
                var id = advisory.GetProperty("ghsa_id").GetString();
                var cve = advisory.TryGetProperty("cve_id", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() : null;
                foreach (var v in advisory.GetProperty("vulnerabilities").EnumerateArray())
                {
                    var name = v.GetProperty("package").GetProperty("name").GetString();
                    if (name is null || !installed.ContainsKey(name)) continue;
                    var (introduced, fixedIn) = ParseRange(v.TryGetProperty("vulnerable_version_range", out var r) ? r.GetString() : null,
                        v.TryGetProperty("first_patched_version", out var fp) && fp.ValueKind == JsonValueKind.String ? fp.GetString() : null);
                    content.Advisories.Add(new Advisory
                    {
                        Id = id, Summary = advisory.GetProperty("summary").GetString(), Severity = MapSeverity(advisory.GetProperty("severity").GetString()),
                        PackageName = name, Introduced = introduced, Fixed = fixedIn, Aliases = cve is null ? [] : [cve],
                        PublishedDate = advisory.TryGetProperty("published_at", out var pub) && pub.ValueKind == JsonValueKind.String ? pub.GetDateTime() : null,
                        Url = advisory.TryGetProperty("html_url", out var h) ? h.GetString() : null,
                    });
                }
            }
        }
    }

    internal static (string Introduced, string Fixed) ParseRange(string range, string firstPatched)
    {
        string introduced = null, fixedIn = firstPatched;
        foreach (var part in (range ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.StartsWith(">=")) introduced = part[2..].Trim();
            else if (part.StartsWith('<') && !part.StartsWith("<=") && fixedIn is null) fixedIn = part[1..].Trim();
            else if (part.StartsWith('=') && !part.StartsWith("==")) { introduced = part[1..].Trim(); }
        }
        return (introduced, fixedIn);
    }

    // ---------- OSV (api.osv.dev, NuGet ecosystem) ----------

    private async Task ReadOsvAsync(RuleSource source, SourceContent content, CancellationToken cancellationToken)
    {
        var baseUrl = string.IsNullOrEmpty(source.Location) ? "https://api.osv.dev" : source.Location.TrimEnd('/');
        var installed = await InstalledPackagesAsync(cancellationToken);
        // shipped versions that don't run are asked about too: they run if the load order changes
        var versions = await InstalledVersionsAsync(cancellationToken);
        using var client = Client(null);
        var ids = new HashSet<string>();
        foreach (var batch in versions.Chunk(500))
        {
            var body = JsonSerializer.Serialize(new
            {
                queries = batch.Select(p => new { package = new { name = p.Name, ecosystem = "NuGet" }, version = p.Version }),
            });
            using var response = await client.PostAsync(baseUrl + "/v1/querybatch", new StringContent(body, Encoding.UTF8, "application/json"), cancellationToken);
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            foreach (var result in doc.RootElement.GetProperty("results").EnumerateArray())
            {
                if (!result.TryGetProperty("vulns", out var vulns)) continue;
                foreach (var v in vulns.EnumerateArray()) ids.Add(v.GetProperty("id").GetString());
            }
        }
        foreach (var id in ids.Take(200))
        {
            var json = await client.GetStringAsync($"{baseUrl}/v1/vulns/{Uri.EscapeDataString(id)}", cancellationToken);
            AddOsvRecord(json, content.Advisories, installed);
        }
    }

    internal static void AddOsvRecord(string json, IList<Advisory> advisories, IDictionary<string, string> onlyPackages)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var id = root.GetProperty("id").GetString();
        var summary = root.TryGetProperty("summary", out var s) ? s.GetString() : root.TryGetProperty("details", out var d) ? d.GetString()?.Split('\n')[0] : id;
        var aliases = root.TryGetProperty("aliases", out var al) ? al.EnumerateArray().Select(a => a.GetString()).ToList() : [];
        var url = root.TryGetProperty("references", out var refs)
            ? refs.EnumerateArray().Where(r => r.TryGetProperty("type", out var t) && t.GetString() is "ADVISORY" or "WEB").Select(r => r.GetProperty("url").GetString()).FirstOrDefault()
            : null;
        var severity = Severity.High;
        if (root.TryGetProperty("database_specific", out var dbs) && dbs.TryGetProperty("severity", out var sev) && sev.ValueKind == JsonValueKind.String)
        {
            severity = MapSeverity(sev.GetString());
        }
        foreach (var affected in root.GetProperty("affected").EnumerateArray())
        {
            var package = affected.GetProperty("package");
            if (package.GetProperty("ecosystem").GetString() != "NuGet") continue;
            var name = package.GetProperty("name").GetString();
            if (onlyPackages is not null && !onlyPackages.ContainsKey(name)) continue;
            var packageSeverity = affected.TryGetProperty("database_specific", out var ads) && ads.TryGetProperty("severity", out var ps) && ps.ValueKind == JsonValueKind.String
                ? MapSeverity(ps.GetString()) : severity;
            var published = root.TryGetProperty("published", out var p) && p.ValueKind == JsonValueKind.String ? p.GetDateTime() : (DateTime?)null;
            foreach (var range in affected.TryGetProperty("ranges", out var ranges) ? ranges.EnumerateArray() : Enumerable.Empty<JsonElement>())
            {
                // GIT ranges name commits, not package versions
                if (range.TryGetProperty("type", out var type) && type.GetString() == "GIT") continue;
                foreach (var (introduced, fixedIn) in OsvIntervals(range.GetProperty("events")))
                {
                    advisories.Add(new Advisory
                    {
                        Id = id, Summary = summary, Severity = packageSeverity, PackageName = name, Introduced = introduced, Fixed = fixedIn,
                        Aliases = aliases, Url = url, PublishedDate = published,
                    });
                }
            }
        }
    }

    /// <summary>
    /// The affected intervals of one OSV range. Its events are a sequence (introduced A, fixed B, introduced C, fixed D, …):
    /// each introduced opens an interval and the next fixed closes it; an interval still open at the end has no fix.
    /// A last_affected event closes the interval too, but the model has no "up to and including" bound, so that interval is
    /// kept open (Fixed null): it over-reports versions after last_affected rather than missing affected ones.
    /// </summary>
    internal static IList<(string Introduced, string Fixed)> OsvIntervals(JsonElement events)
    {
        var intervals = new List<(string, string)>();
        string introduced = null;
        var open = false;
        foreach (var e in events.EnumerateArray())
        {
            if (e.TryGetProperty("introduced", out var i))
            {
                // a second introduced before a fix doesn't start a new interval: the earlier one already covers it
                if (!open)
                {
                    introduced = i.GetString();
                    open = true;
                }
            }
            else if (e.TryGetProperty("fixed", out var f))
            {
                if (open)
                {
                    intervals.Add((introduced, f.GetString()));
                    open = false;
                }
                else if (intervals.Count == 0)
                {
                    // a fix with no introduced before it: affected from the first version
                    intervals.Add((null, f.GetString()));
                }
            }
            else if (e.TryGetProperty("last_affected", out _) && open)
            {
                intervals.Add((introduced, null));
                open = false;
            }
        }
        if (open)
        {
            intervals.Add((introduced, null));
        }
        return intervals;
    }

    // ---------- CISA Known Exploited Vulnerabilities ----------

    private async Task ReadKevAsync(RuleSource source, SourceContent content, CancellationToken cancellationToken)
    {
        var url = string.IsNullOrEmpty(source.Location)
            ? "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            : source.Location;
        string json;
        if (url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            using var client = Client(null);
            json = await client.GetStringAsync(url, cancellationToken);
        }
        else
        {
            json = await File.ReadAllTextAsync(url, cancellationToken);
        }
        using var doc = JsonDocument.Parse(json);
        foreach (var v in doc.RootElement.GetProperty("vulnerabilities").EnumerateArray())
        {
            var cve = v.GetProperty("cveID").GetString();
            if (cve is not null) content.ExploitedCves.Add(cve);
        }
    }

    private async Task<IDictionary<string, string>> InstalledPackagesAsync(CancellationToken cancellationToken) =>
        (await InstalledVersionsAsync(cancellationToken))
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Version, StringComparer.OrdinalIgnoreCase);

    /// <summary>Every package version on disk: the one that runs first, then other versions modules ship.</summary>
    private async Task<IList<(string Name, string Version)>> InstalledVersionsAsync(CancellationToken cancellationToken)
    {
        var list = (IList<object>)FactJson.Normalize(new { p = await packages.CollectAsync(cancellationToken) })["p"];
        return list.OfType<IDictionary<string, object>>().SelectMany(p =>
        {
            var name = p["name"].ToString();
            var others = p.TryGetValue("otherVersions", out var o) && o is IList<object> l ? l.OfType<IDictionary<string, object>>().Select(x => x["version"]?.ToString()) : [];
            return new[] { p["version"]?.ToString() }.Concat(others).Where(v => !string.IsNullOrEmpty(v)).Distinct().Select(v => (name, v));
        }).ToList();
    }

    private HttpClient Client(string token)
    {
        var client = httpClientFactory.CreateClient(HttpClientName);
        client.Timeout = TimeSpan.FromSeconds(30);
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        if (!string.IsNullOrEmpty(token))
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        return client;
    }

    private static Severity MapSeverity(string value) => value?.ToLowerInvariant() switch
    {
        "critical" => Severity.Critical,
        "high" => Severity.High,
        "moderate" or "medium" => Severity.Medium,
        "low" => Severity.Low,
        _ => Severity.High,
    };
}

/// <summary>Writes the custom rules pack as YAML (VC Rule Pack v1).</summary>
public static class CustomPackWriter
{
    public static string Write(string id, string version, string title, string publisher, IList<Control> controls)
    {
        var doc = new
        {
            apiVersion = "securityposture.virtocommerce.com/v1",
            kind = "RulePack",
            metadata = new { id, version, title, publisher },
            controls = controls.Select(c => new
            {
                id = c.Id,
                title = c.Title,
                description = c.Description,
                category = c.Category ?? ControlCategories.ApplicationHardening,
                severity = c.Severity ?? "medium",
                appliesTo = new { asset = c.AppliesTo?.Asset ?? "installation", environments = c.AppliesTo?.Environments ?? [] },
                check = new { facts = c.Check?.Facts ?? [], cel = c.Check?.Cel },
                remediation = new { kind = c.Remediation?.Kind ?? "guided", guidance = c.Remediation?.Guidance },
            }),
        };
        return new YamlDotNet.Serialization.SerializerBuilder()
            .WithNamingConvention(YamlDotNet.Serialization.NamingConventions.NullNamingConvention.Instance)
            .ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull)
            .Build().Serialize(doc);
    }
}

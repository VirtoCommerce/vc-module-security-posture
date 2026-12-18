using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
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
    // package names per GitHub advisory query (the affects parameter)
    private const int GitHubAffectsBatchSize = 25;
    // package versions per OSV querybatch request
    private const int OsvQueryBatchSize = 500;
    // OSV records fetched per check
    private const int MaxOsvRecords = 200;
    private const string AtLeast = ">=";
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
    private static readonly string[] FeedRoles = ["root.json", "timestamp.json", "snapshot.json", "targets.json"];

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
                await ReadFeedAsync(source, token, content, cancellationToken);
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

    // key id: the first 16 hex characters of the fingerprint (SHA-256 of the public key PEM)
    private const int FeedKeyIdLength = 16;

    /// <summary>
    /// Reads a signed feed from a folder or over HTTP(S). A token is a SAS (Azure Blob Storage): it is sent as the query
    /// string of every request, and never appears in a message, because a message ends up in the source's status.
    /// </summary>
    private async Task ReadFeedAsync(RuleSource source, string token, SourceContent content, CancellationToken cancellationToken)
    {
        var address = VirtoFeeds.Address(source.Location, token);
        // a token that is only a query string gives no address: never read a relative path
        if (string.IsNullOrWhiteSpace(address.BaseUrl))
        {
            throw new InvalidOperationException("The feed has no location.");
        }
        using var client = VirtoFeeds.IsHttp(address.BaseUrl) ? Client(null) : null;
        Task<byte[]> Read(string relative) => FeedFileAsync(client, address, relative, cancellationToken);

        var rootBytes = await Read("root.json");
        var root = JsonDocument.Parse(rootBytes).RootElement.GetProperty("signed");
        var key = root.GetProperty("keys").EnumerateObject().First();
        var publicPem = key.Value.GetProperty("keyval").GetProperty("public").GetString();
        VerifyFeedKey(source, key.Name, publicPem);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(publicPem);

        var files = new Dictionary<string, byte[]>();
        foreach (var name in FeedRoles)
        {
            var bytes = name == "root.json" ? rootBytes : await Read(name);
            VerifyFeedRole(ecdsa, name, bytes, await Read(name + ".sig"));
            files[name] = bytes;
        }
        VerifyFeedChain(files);

        foreach (var target in JsonDocument.Parse(files["targets.json"]).RootElement.GetProperty("signed").GetProperty("targets").EnumerateObject())
        {
            var bytes = await Read("targets/" + target.Name);
            if (Sha256Hex(bytes) != target.Value.GetProperty("hashes").GetProperty("sha256").GetString())
            {
                throw new InvalidOperationException($"{target.Name} doesn't match its signed hash. Nothing was imported.");
            }
            AddFeedTarget(target.Name, Encoding.UTF8.GetString(bytes), content);
        }
    }

    /// <summary>
    /// The key root.json names must be the key it carries (its id is the start of the key's fingerprint), and, when the
    /// source trusts a key (Ref: a key id or a full fingerprint), that key: a feed host can't swap in its own key.
    /// </summary>
    internal static void VerifyFeedKey(RuleSource source, string keyId, string publicPem)
    {
        var fingerprint = Sha256Hex(Encoding.UTF8.GetBytes(publicPem ?? string.Empty));
        if (!string.Equals(keyId, fingerprint[..FeedKeyIdLength], StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"root.json names key {keyId}, but the public key it carries is {fingerprint[..FeedKeyIdLength]}. Nothing was imported.");
        }
        var trusted = source.Ref?.Trim();
        if (!string.IsNullOrEmpty(trusted)
            && (trusted.Length < FeedKeyIdLength || !fingerprint.StartsWith(trusted, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"The feed is signed with key {keyId}, not the trusted key {trusted}. Nothing was imported.");
        }
    }

    private static async Task<byte[]> FeedFileAsync(HttpClient client, (string BaseUrl, string Query) address, string relative, CancellationToken cancellationToken)
    {
        if (client is null)
        {
            return await File.ReadAllBytesAsync(Path.Combine(address.BaseUrl, relative.Replace('/', Path.DirectorySeparatorChar)), cancellationToken);
        }
        var url = address.BaseUrl + "/" + relative + (address.Query is null ? string.Empty : "?" + address.Query);
        HttpResponseMessage response;
        try
        {
            response = await client.GetAsync(url, HttpCompletionOption.ResponseContentRead, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            // the handler's message names the host, never the query string
            throw new InvalidOperationException($"{relative} couldn't be read from {new Uri(address.BaseUrl).Host}: {ex.Message}", ex);
        }
        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException(FeedHttpError(relative, response.StatusCode, address.Query is not null));
            }
            return await response.Content.ReadAsByteArrayAsync(cancellationToken);
        }
    }

    internal static string FeedHttpError(string relative, HttpStatusCode status, bool withToken)
    {
        var code = $"{(int)status} {status}";
        return status switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden when withToken =>
                $"The feed refused the token ({code}): it is wrong, expired or revoked. Ask Virto Commerce for a new SAS token.",
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.Conflict when !withToken =>
                $"The feed needs a token ({code}). Enter the SAS token in the source.",
            HttpStatusCode.NotFound when !withToken =>
                $"{relative} was not found ({code}). Check the address; a private feed also needs its SAS token.",
            HttpStatusCode.NotFound => $"{relative} was not found ({code}). Check the address.",
            _ => $"{relative} couldn't be read: the feed answered {code}.",
        };
    }

    private static void VerifyFeedRole(ECDsa ecdsa, string name, byte[] bytes, byte[] signatureFile)
    {
        var signature = Convert.FromBase64String(Encoding.UTF8.GetString(signatureFile).Trim());
        if (!ecdsa.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
        {
            throw new InvalidOperationException($"The signature of {name} is not valid. Nothing was imported.");
        }
        var expires = JsonDocument.Parse(bytes).RootElement.GetProperty("signed").GetProperty("expires").GetDateTime();
        if (expires < DateTime.UtcNow)
        {
            throw new InvalidOperationException($"{name} expired on {expires:yyyy-MM-dd}. Nothing was imported.");
        }
    }

    private static void VerifyFeedChain(Dictionary<string, byte[]> files)
    {
        string Expected(string file, string entry) =>
            JsonDocument.Parse(files[file]).RootElement.GetProperty("signed").GetProperty("meta").GetProperty(entry).GetProperty("hashes").GetProperty("sha256").GetString();
        if (Expected("timestamp.json", "snapshot.json") != Sha256Hex(files["snapshot.json"]))
        {
            throw new InvalidOperationException("snapshot.json doesn't match the timestamp.");
        }
        if (Expected("snapshot.json", "targets.json") != Sha256Hex(files["targets.json"]))
        {
            throw new InvalidOperationException("targets.json doesn't match the snapshot.");
        }
    }

    private static void AddFeedTarget(string name, string text, SourceContent content)
    {
        if (name.StartsWith("packs/", StringComparison.Ordinal))
        {
            content.Packs.Add((name, text));
        }
        else if (name.StartsWith("advisories/", StringComparison.Ordinal))
        {
            AddOsvRecord(text, content.Advisories, null);
        }
    }

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    // ---------- GitHub repository: index.json lists packs and OSV advisories ----------

    /// <summary>Where a repository keeps its rules when no folder is given and index.json isn't at the root (Virto's own layout).</summary>
    public const string DefaultRulesFolder = "rules";

    private async Task ReadGitHubRepositoryAsync(RuleSource source, string token, SourceContent content, CancellationToken cancellationToken)
    {
        using var client = Client(token);
        var basePath = string.IsNullOrWhiteSpace(source.Path) ? "" : source.Path.Trim('/') + "/";
        Task<string> Raw(string path) => GitHubRawAsync(client, source, token, basePath + path, cancellationToken);

        // No folder given: the root first, then the rules folder, so people don't have to know the layout.
        var indexJson = basePath.Length == 0 ? await GitHubRawAsync(client, source, token, "index.json", cancellationToken, allowMissing: true) : null;
        if (indexJson is null && basePath.Length == 0)
        {
            basePath = DefaultRulesFolder + "/";
        }
        indexJson ??= await Raw("index.json");

        using var index = JsonDocument.Parse(indexJson);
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

    private static string GitHubRawUrl(RuleSource source, string path)
    {
        var gitRef = string.IsNullOrEmpty(source.Ref) ? "HEAD" : source.Ref;
        return $"https://raw.githubusercontent.com/{source.Location}/{Uri.EscapeDataString(gitRef)}/{path}";
    }

    private static string GitHubApiUrl(RuleSource source, string path)
    {
        var query = string.IsNullOrEmpty(source.Ref) ? "" : $"?ref={Uri.EscapeDataString(source.Ref)}";
        return $"https://api.github.com/repos/{source.Location}/contents/{path}" + query;
    }

    /// <summary>A file's raw content; null for a missing file when <paramref name="allowMissing"/> is set, otherwise a missing file throws.</summary>
    private static async Task<string> GitHubRawAsync(HttpClient client, RuleSource source, string token, string path, CancellationToken cancellationToken, bool allowMissing = false)
    {
        // Without a token the repository is public: raw.githubusercontent.com has no API rate limit (the anonymous
        // API allows 60 requests an hour per IP address, shared by everything behind the same NAT). With a token
        // (a private repository) the API is used.
        var url = string.IsNullOrEmpty(token) ? GitHubRawUrl(source, path) : GitHubApiUrl(source, path);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.ParseAdd("application/vnd.github.raw+json");
        using var response = await client.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            if (allowMissing)
            {
                return null;
            }
            throw new InvalidOperationException(GitHubNotFoundMessage(source, token, path));
        }
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            throw new InvalidOperationException($"GitHub refused access to {source.Location} ({(int)response.StatusCode}). Check the token or the rate limit.");
        }
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    private static string GitHubNotFoundMessage(RuleSource source, string token, string path)
    {
        var branch = string.IsNullOrEmpty(source.Ref) ? " on the default branch" : $" on {source.Ref}";
        var hint = token is null ? "; if the repository is private, add a token with read access to its contents." : ".";
        return $"{path} was not found in {source.Location}{branch}. Check the folder and the branch{hint}";
    }

    // ---------- GitHub Advisory Database (REST /advisories, ecosystem nuget) ----------

    private async Task ReadGitHubAdvisoriesAsync(string token, SourceContent content, CancellationToken cancellationToken)
    {
        var installed = await InstalledPackagesAsync(cancellationToken);
        using var client = Client(token);
        foreach (var batch in installed.Keys.Where(n => !n.StartsWith("runtime.", StringComparison.OrdinalIgnoreCase)).Chunk(GitHubAffectsBatchSize))
        {
            var url = "https://api.github.com/advisories?ecosystem=nuget&per_page=100&affects=" + Uri.EscapeDataString(string.Join(",", batch));
            using var response = await client.GetAsync(url, cancellationToken);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                throw new InvalidOperationException($"GitHub refused the advisory query ({(int)response.StatusCode}); add a token to raise the rate limit.");
            }
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            foreach (var advisory in doc.RootElement.EnumerateArray())
            {
                AddGitHubAdvisory(advisory, installed, content.Advisories);
            }
        }
    }

    private static void AddGitHubAdvisory(JsonElement advisory, IDictionary<string, string> installed, IList<Advisory> advisories)
    {
        var id = advisory.GetProperty("ghsa_id").GetString();
        var cve = StringOrNull(advisory, "cve_id");
        foreach (var v in advisory.GetProperty("vulnerabilities").EnumerateArray())
        {
            var name = v.GetProperty("package").GetProperty("name").GetString();
            if (name is null || !installed.ContainsKey(name))
            {
                continue;
            }
            var (introduced, fixedIn) = ParseRange(v.TryGetProperty("vulnerable_version_range", out var r) ? r.GetString() : null,
                StringOrNull(v, "first_patched_version"));
            advisories.Add(new Advisory
            {
                Id = id, Summary = advisory.GetProperty("summary").GetString(), Severity = MapSeverity(advisory.GetProperty("severity").GetString()),
                PackageName = name, Introduced = introduced, Fixed = fixedIn, Aliases = cve is null ? [] : [cve],
                PublishedDate = DateOrNull(advisory, "published_at"),
                Url = advisory.TryGetProperty("html_url", out var h) ? h.GetString() : null,
            });
        }
    }

    /// <summary>A string property, or null when it is missing or not a string (GitHub sends null for absent values).</summary>
    private static string StringOrNull(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static DateTime? DateOrNull(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetDateTime() : null;

    internal static (string Introduced, string Fixed) ParseRange(string range, string firstPatched)
    {
        string introduced = null;
        var fixedIn = firstPatched;
        foreach (var part in (range ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.StartsWith(AtLeast))
            {
                introduced = part[AtLeast.Length..].Trim();
            }
            else if (part.StartsWith('<') && !part.StartsWith("<=") && fixedIn is null)
            {
                fixedIn = part[1..].Trim();
            }
            else if (part.StartsWith('=') && !part.StartsWith("=="))
            {
                introduced = part[1..].Trim();
            }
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
        foreach (var batch in versions.Chunk(OsvQueryBatchSize))
        {
            var body = JsonSerializer.Serialize(new
            {
                queries = batch.Select(p => new { package = new { name = p.Name, ecosystem = "NuGet" }, version = p.Version }),
            });
            using var response = await client.PostAsync(baseUrl + "/v1/querybatch", new StringContent(body, Encoding.UTF8, "application/json"), cancellationToken);
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            var found = doc.RootElement.GetProperty("results").EnumerateArray()
                .Where(result => result.TryGetProperty("vulns", out _))
                .SelectMany(result => result.GetProperty("vulns").EnumerateArray())
                .Select(v => v.GetProperty("id").GetString());
            ids.UnionWith(found);
        }
        foreach (var id in ids.Take(MaxOsvRecords))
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
        var record = new Advisory
        {
            Id = id,
            Summary = OsvSummary(root, id),
            Details = root.TryGetProperty("details", out var details) ? details.GetString() : null,
            Aliases = root.TryGetProperty("aliases", out var al) ? al.EnumerateArray().Select(a => a.GetString()).ToList() : [],
            Url = OsvUrl(root),
            Severity = OsvSeverity(root, Severity.High),
        };
        foreach (var affected in root.GetProperty("affected").EnumerateArray())
        {
            var package = affected.GetProperty("package");
            if (package.GetProperty("ecosystem").GetString() != "NuGet")
            {
                continue;
            }
            var name = package.GetProperty("name").GetString();
            if (onlyPackages is null || onlyPackages.ContainsKey(name))
            {
                AddOsvAffected(root, affected, name, record, advisories);
            }
        }
    }

    private static string OsvSummary(JsonElement root, string id)
    {
        if (root.TryGetProperty("summary", out var s))
        {
            return s.GetString();
        }
        return root.TryGetProperty("details", out var d) ? d.GetString()?.Split('\n')[0] : id;
    }

    private static string OsvUrl(JsonElement root) =>
        root.TryGetProperty("references", out var refs)
            ? refs.EnumerateArray().Where(r => r.TryGetProperty("type", out var t) && t.GetString() is "ADVISORY" or "WEB").Select(r => r.GetProperty("url").GetString()).FirstOrDefault()
            : null;

    /// <summary>database_specific.severity of an OSV record or of one affected package, else <paramref name="fallback"/>.</summary>
    private static Severity OsvSeverity(JsonElement element, Severity fallback) =>
        element.TryGetProperty("database_specific", out var dbs) && dbs.TryGetProperty("severity", out var sev) && sev.ValueKind == JsonValueKind.String
            ? MapSeverity(sev.GetString())
            : fallback;

    private static void AddOsvAffected(JsonElement root, JsonElement affected, string name, Advisory record, IList<Advisory> advisories)
    {
        var packageSeverity = OsvSeverity(affected, record.Severity);
        var published = DateOrNull(root, "published");
        var ranges = affected.TryGetProperty("ranges", out var r) ? r.EnumerateArray() : Enumerable.Empty<JsonElement>();
        // GIT ranges name commits, not package versions
        foreach (var range in ranges.Where(x => !(x.TryGetProperty("type", out var type) && type.GetString() == "GIT")))
        {
            foreach (var (introduced, fixedIn) in OsvIntervals(range.GetProperty("events")))
            {
                advisories.Add(new Advisory
                {
                    Id = record.Id, Summary = record.Summary, Details = record.Details, Severity = packageSeverity, PackageName = name, Introduced = introduced, Fixed = fixedIn,
                    Aliases = record.Aliases, Url = record.Url, PublishedDate = published,
                });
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
            if (cve is not null)
            {
                content.ExploitedCves.Add(cve);
            }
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
        client.Timeout = RequestTimeout;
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
            controls = controls.Select(ToYaml),
        };
        return new YamlDotNet.Serialization.SerializerBuilder()
            .WithNamingConvention(YamlDotNet.Serialization.NamingConventions.NullNamingConvention.Instance)
            .ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull)
            .Build().Serialize(doc);
    }

    private static object ToYaml(Control c) => new
    {
        id = c.Id,
        title = c.Title,
        description = c.Description,
        category = c.Category ?? ControlCategories.ApplicationHardening,
        severity = c.Severity ?? "medium",
        appliesTo = ScopeYaml(c.AppliesTo),
        check = CheckYaml(c.Check),
        remediation = RemediationYaml(c.Remediation),
    };

    private static object ScopeYaml(ControlScope scope) =>
        new { asset = scope?.Asset ?? "installation", environments = scope?.Environments ?? [] };

    private static object CheckYaml(ControlCheck check) => new { facts = check?.Facts ?? [], cel = check?.Cel };

    private static object RemediationYaml(ControlRemediation remediation) =>
        new { kind = remediation?.Kind ?? "guided", guidance = remediation?.Guidance };
}

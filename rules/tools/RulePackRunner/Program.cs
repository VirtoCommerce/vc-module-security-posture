// Evaluates a profile's rule packs against a fact snapshot with Celly (CEL), matches OSV advisories,
// verifies the local signed feed, and compares the outcome with rules/expected/<facts>.json.
//
// Usage: dotnet run --project rules/tools/RulePackRunner -- <rules folder> <facts file> [--update-expected]
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Celly;
using Celly.Checking;
using Celly.Types;
using YamlDotNet.Serialization;

var rulesDir = Path.GetFullPath(args.Length > 0 ? args[0] : "rules");
var factsPath = Path.GetFullPath(args.Length > 1 ? args[1] : Path.Combine(rulesDir, "facts", "example-default-production.json"));
var updateExpected = args.Contains("--update-expected");

var yaml = new DeserializerBuilder().Build();
object? LoadYaml(string path) => Normalize(yaml.Deserialize<object>(File.ReadAllText(path)));

// 1. Feed: verify signatures and hashes, and that the packaged pack equals the local one. The published feeds are built
// and signed in VirtoCommerce/vc-security-advisories; a feed folder here is optional (for example one downloaded to check it).
var feedDir = Path.Combine(rulesDir, "feeds", "virto-public");
Console.WriteLine(Directory.Exists(feedDir)
    ? FeedVerifier.Verify(feedDir, Path.Combine(rulesDir, "packs"))
    : "Feed: no local feed in feeds/virto-public; the published feeds are built in vc-security-advisories (tools/build-feed.mjs).");

// 2. Profile, packs, overrides.
var profile = (Dictionary<string, object?>)LoadYaml(Path.Combine(rulesDir, "profiles", "vc-recommended-production.yaml"))!;
var packs = Directory.GetFiles(Path.Combine(rulesDir, "packs"), "*.yaml")
    .Select(p => (Dictionary<string, object?>)LoadYaml(p)!)
    .ToDictionary(p => (string)Get(p, "metadata", "id")!);
var included = ((List<object?>)profile["include"]!).Select(i => (string)Get(i, "pack")!).ToList();
var overrides = ((List<object?>)profile["overrides"]!).Cast<Dictionary<string, object?>>()
    .ToDictionary(o => (string)o["control"]!);

var facts = (Dictionary<string, object?>)FromJson(JsonDocument.Parse(File.ReadAllText(factsPath)).RootElement)!;
var environment = (string)Get(facts, "installation", "environment")!;
var modules = (Dictionary<string, object?>)facts["modules"]!;

// 3. CEL environment: every fact area, the current item and the control's parameters are dynamic values.
var areas = facts.Keys.Where(k => !k.StartsWith('$')).ToList();
var env = CelEnv.Create(new CelEnvSettings
{
    Declarations = [.. areas.Select(a => new VariableDecl(a, CelType.Dyn)),
                    new VariableDecl("item", CelType.Dyn), new VariableDecl("params", CelType.Dyn)],
});

var results = new List<Result>();
foreach (var packId in included)
{
    foreach (var c in ((List<object?>)packs[packId]["controls"]!).Cast<Dictionary<string, object?>>())
    {
        var id = (string)c["id"]!;
        var ov = overrides.GetValueOrDefault(id);
        if (ov is not null && ov.GetValueOrDefault("enabled") is false)
        {
            results.Add(new(id, "installation", "Disabled", "profile override"));
            continue;
        }
        var applies = (Dictionary<string, object?>)c["appliesTo"]!;
        if (applies.GetValueOrDefault("environments") is List<object?> envs && !envs.Contains(environment))
        {
            results.Add(new(id, "installation", "NotApplicable", $"not in {environment}"));
            continue;
        }
        if (applies.GetValueOrDefault("whenModule") is string needed && !modules.ContainsKey(needed))
        {
            results.Add(new(id, "installation", "NotApplicable", $"{needed} not installed"));
            continue;
        }

        var check = (Dictionary<string, object?>)c["check"]!;
        if (check.GetValueOrDefault("kind") as string == "advisory")
        {
            results.AddRange(AdvisoryMatcher.Match(id, (List<object?>)facts["packages"]!, Path.Combine(rulesDir, "advisories", "osv")));
            continue;
        }

        var parameters = new Dictionary<string, object?>((c.GetValueOrDefault("parameters") as Dictionary<string, object?>) ?? []);
        if (ov?.GetValueOrDefault("parameters") is Dictionary<string, object?> po)
        {
            foreach (var kv in po) parameters[kv.Key] = kv.Value;
        }

        CelProgram program;
        try { program = env.Compile((string)check["cel"]!); }
        catch (Exception ex) { results.Add(new(id, "installation", "Error", "compile: " + ex.Message)); continue; }

        var asset = (string)applies["asset"]!;
        var items = asset switch
        {
            "installation" => [(Key: "installation", Value: (object?)null)],
            "store" => List("stores"),
            "apiKey" => List("apiKeys"),
            "oauthApp" => List("oauthApps"),
            "platform" => List("platformRelease"),
            _ => throw new InvalidOperationException($"Unknown asset {asset}"),
        };
        if (applies.GetValueOrDefault("match") is Dictionary<string, object?> match && match.GetValueOrDefault("storeId") is string storeId)
        {
            items = items.Where(i => i.Key == storeId).ToList();
        }

        foreach (var (key, item) in items)
        {
            var vars = areas.ToDictionary(a => a, a => facts[a]);
            vars["item"] = item;
            vars["params"] = parameters;
            try
            {
                var value = program.Eval(vars);
                var text = value?.ToString() ?? "null";
                results.Add(new(id, key, text is "true" or "True" ? "Pass" : text is "false" or "False" ? "Fail" : "Error", text));
            }
            catch (Exception ex) { results.Add(new(id, key, "Error", ex.Message)); }
        }

        List<(string Key, object? Value)> List(string area) =>
            ((List<object?>)facts[area]!).Select(i => ((string)Get(i, "id")!, i)).ToList();
    }
}

// 4. Report and compare with the expected outcome.
foreach (var r in results)
{
    Console.WriteLine($"{r.Outcome,-14} {r.ControlId,-12} {r.Asset,-30} {(r.Outcome is "Pass" or "Fail" ? "" : r.Detail)}");
}
Console.WriteLine($"Pass {results.Count(r => r.Outcome == "Pass")}, Fail {results.Count(r => r.Outcome == "Fail")}, " +
                  $"N/A {results.Count(r => r.Outcome == "NotApplicable")}, Disabled {results.Count(r => r.Outcome == "Disabled")}, Error {results.Count(r => r.Outcome == "Error")}");

var expectedPath = Path.Combine(rulesDir, "expected", Path.GetFileName(factsPath));
var actual = results.Select(r => $"{r.ControlId} {r.Asset} {r.Outcome}").ToList();
if (updateExpected)
{
    File.WriteAllText(expectedPath, JsonSerializer.Serialize(actual, new JsonSerializerOptions { WriteIndented = true }) + "\n");
    Console.WriteLine($"Expected outcome written to {expectedPath}.");
    return 0;
}
if (!File.Exists(expectedPath))
{
    Console.WriteLine("No expected outcome to compare with; run with --update-expected after reviewing.");
    return results.Any(r => r.Outcome == "Error") ? 1 : 0;
}
var expected = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(expectedPath))!;
var missing = expected.Except(actual).ToList();
var extra = actual.Except(expected).ToList();
foreach (var m in missing) Console.WriteLine("EXPECTED, NOT FOUND: " + m);
foreach (var e in extra) Console.WriteLine("FOUND, NOT EXPECTED: " + e);
Console.WriteLine(missing.Count + extra.Count == 0 ? "Matches the expected outcome." : "Differs from the expected outcome.");
return missing.Count + extra.Count == 0 ? 0 : 1;

static object? Get(object? node, params string[] path)
{
    foreach (var p in path) node = (node as Dictionary<string, object?>)?.GetValueOrDefault(p);
    return node;
}

// YAML scalars come back as strings; give numbers and booleans their CEL types.
static object? Normalize(object? node) => node switch
{
    Dictionary<object, object?> map => map.ToDictionary(kv => kv.Key.ToString()!, kv => Normalize(kv.Value)),
    List<object?> list => list.Select(Normalize).ToList(),
    string s when long.TryParse(s, out var l) => l,
    string s when s is "true" or "false" => s == "true",
    _ => node,
};

static object? FromJson(JsonElement e) => e.ValueKind switch
{
    JsonValueKind.Object => e.EnumerateObject().ToDictionary(p => p.Name, p => FromJson(p.Value)),
    JsonValueKind.Array => e.EnumerateArray().Select(FromJson).ToList(),
    JsonValueKind.String => e.GetString(),
    JsonValueKind.Number => e.TryGetInt64(out var l) ? l : e.GetDouble(),
    JsonValueKind.True => true,
    JsonValueKind.False => false,
    _ => null,
};

record Result(string ControlId, string Asset, string Outcome, string Detail);

static class AdvisoryMatcher
{
    public static IEnumerable<Result> Match(string controlId, List<object?> packages, string osvDir)
    {
        var advisories = Directory.GetFiles(osvDir, "*.json").Select(f => JsonDocument.Parse(File.ReadAllText(f)).RootElement).ToList();
        foreach (var p in packages.Cast<Dictionary<string, object?>>())
        {
            var name = (string)p["name"]!;
            var version = Version.Parse((string)p["version"]!);
            var hits = advisories.Where(a => a.GetProperty("affected").EnumerateArray().Any(af =>
                af.GetProperty("package").GetProperty("ecosystem").GetString() == "NuGet" &&
                af.GetProperty("package").GetProperty("name").GetString() == name &&
                af.GetProperty("ranges").EnumerateArray().Any(r => InRange(version, r.GetProperty("events")))))
                .Select(a => a.GetProperty("id").GetString())
                .ToList();
            yield return new(controlId, $"{name} {version}", hits.Count == 0 ? "Pass" : "Fail", string.Join(", ", hits));
        }
    }

    // OSV ECOSYSTEM range: affected from "introduced" up to, not including, "fixed".
    private static bool InRange(Version v, JsonElement events)
    {
        Version? introduced = null, fixedIn = null;
        foreach (var e in events.EnumerateArray())
        {
            if (e.TryGetProperty("introduced", out var i)) introduced = i.GetString() == "0" ? new Version(0, 0) : Version.Parse(i.GetString()!);
            if (e.TryGetProperty("fixed", out var f)) fixedIn = Version.Parse(f.GetString()!);
        }
        return (introduced is null || v >= introduced) && (fixedIn is null || v < fixedIn);
    }
}

static class FeedVerifier
{
    public static string Verify(string feedDir, string packsDir)
    {
        var root = JsonDocument.Parse(File.ReadAllText(Path.Combine(feedDir, "root.json"))).RootElement.GetProperty("signed");
        using var key = ECDsa.Create();
        key.ImportFromPem(root.GetProperty("keys").EnumerateObject().First().Value.GetProperty("keyval").GetProperty("public").GetString());

        foreach (var name in new[] { "root.json", "timestamp.json", "snapshot.json", "targets.json" })
        {
            var bytes = File.ReadAllBytes(Path.Combine(feedDir, name));
            var sig = Convert.FromBase64String(File.ReadAllText(Path.Combine(feedDir, name + ".sig")).Trim());
            if (!key.VerifyData(bytes, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                return $"Feed: signature of {name} is not valid.";
            var expires = JsonDocument.Parse(bytes).RootElement.GetProperty("signed").GetProperty("expires").GetDateTime();
            if (expires < DateTime.UtcNow) return $"Feed: {name} expired on {expires:u}.";
        }

        string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
        var timestamp = Signed("timestamp.json");
        if (timestamp.GetProperty("meta").GetProperty("snapshot.json").GetProperty("hashes").GetProperty("sha256").GetString() != Hash(Path.Combine(feedDir, "snapshot.json")))
            return "Feed: snapshot.json doesn't match the timestamp.";
        var snapshot = Signed("snapshot.json");
        if (snapshot.GetProperty("meta").GetProperty("targets.json").GetProperty("hashes").GetProperty("sha256").GetString() != Hash(Path.Combine(feedDir, "targets.json")))
            return "Feed: targets.json doesn't match the snapshot.";
        foreach (var t in Signed("targets.json").GetProperty("targets").EnumerateObject())
        {
            var path = Path.Combine(feedDir, "targets", t.Name);
            if (t.Value.GetProperty("hashes").GetProperty("sha256").GetString() != Hash(path))
                return $"Feed: {t.Name} doesn't match its hash.";
        }
        var packaged = Path.Combine(feedDir, "targets", "packs", "vc-best-practices.yaml");
        var local = Path.Combine(packsDir, "vc-best-practices.yaml");
        return Hash(packaged) == Hash(local)
            ? "Feed: signatures, expiry and hashes are valid; the feed's pack equals the local pack."
            : "Feed: valid, but the feed's pack differs from the local pack; rebuild the feed.";

        JsonElement Signed(string name) => JsonDocument.Parse(File.ReadAllText(Path.Combine(feedDir, name))).RootElement.GetProperty("signed");
    }
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Celly;
using Celly.Checking;
using Celly.Types;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using CheckResult = VirtoCommerce.SecurityPosture.Core.Models.CheckResult;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Evaluates control checks written in CEL (Common Expression Language) with Celly.
/// Expressions are side-effect free and see only the fact snapshot, the current asset (item) and parameters (params).</summary>
public class CelRuleEvaluator : IRuleEvaluator
{
    private static readonly string[] _areas =
    [
        "installation", "configuration", "identity", "sessions", "settings", "modules", "packages", "apiKeys",
        "oauthApps", "oauth", "signIns", "endpoints", "data", "stores", "mcp", "platformRelease",
    ];

    private readonly CelEnv _env = CelEnv.Create(new CelEnvSettings
    {
        Declarations =
        [
            .. _areas.Select(a => new VariableDecl(a, CelType.Dyn)),
            new VariableDecl("item", CelType.Dyn),
            new VariableDecl("params", CelType.Dyn),
        ],
    });

    // Compiled programs are cached by expression text. Rule packs hold a few hundred expressions; the cap keeps
    // arbitrary expressions (custom rules) from growing the cache without bound: past it, programs are compiled per call.
    private const int MaxCachedPrograms = 2_000;
    // Offender names listed in the evidence before "and N more"
    private const int MaxOffenderNames = 20;
    // Item fields copied into the evidence
    private const int MaxItemEvidenceFields = 12;
    // Fact values copied into the evidence (the check stops adding once the evidence holds more than this)
    private const int MaxFactEvidenceEntries = 24;
    // How deep nested fact objects are followed
    private const int MaxFactDepth = 3;

    private readonly ConcurrentDictionary<string, CelProgram> _programs = new();

    public IList<CheckResult> Evaluate(Control control, IDictionary<string, object> facts, ProfileOverride profileOverride)
    {
        var parameters = MergeParameters(control, profileOverride);
        var assets = GetAssets(control, facts);
        CelProgram program;
        try
        {
            program = GetProgram(control.Check.Cel);
        }
        catch (Exception ex)
        {
            return assets.Select(a => Result(control, a, CheckOutcome.Error, "The rule doesn't compile: " + ex.Message)).ToList();
        }

        return assets.Select(asset => EvaluateAsset(control, facts, parameters, program, asset)).ToList();
    }

    private static Dictionary<string, object> MergeParameters(Control control, ProfileOverride profileOverride)
    {
        var parameters = new Dictionary<string, object>(control.Parameters ?? new Dictionary<string, object>());
        if (profileOverride?.Parameters is not null)
        {
            foreach (var (k, v) in profileOverride.Parameters)
            {
                parameters[k] = v;
            }
        }
        return FactJson.Normalize(parameters);
    }

    private CheckResult EvaluateAsset(Control control, IDictionary<string, object> facts, Dictionary<string, object> parameters, CelProgram program, Asset asset)
    {
        var vars = new Dictionary<string, object>();
        foreach (var area in _areas)
        {
            vars[area] = facts.TryGetValue(area, out var value) ? value : new Dictionary<string, object>();
        }
        vars["item"] = asset.Item;
        vars["params"] = parameters;
        try
        {
            var text = program.Eval(vars)?.ToString();
            var outcome = ToOutcome(text);
            var result = Result(control, asset, outcome, outcome == CheckOutcome.Error ? "The rule returned " + text : null);
            result.Evidence = BuildEvidence(control, facts, asset.Item);
            if (outcome == CheckOutcome.Fail && !string.IsNullOrWhiteSpace(control.Check.Offenders))
            {
                AddOffenders(control.Check.Offenders, vars, result.Evidence);
            }
            return result;
        }
        catch (Exception ex)
        {
            return Result(control, asset, CheckOutcome.Error, ex.Message);
        }
    }

    private static CheckOutcome ToOutcome(string text) => text switch
    {
        "true" or "True" => CheckOutcome.Pass,
        "false" or "False" => CheckOutcome.Fail,
        _ => CheckOutcome.Error,
    };

    private CelProgram GetProgram(string cel)
    {
        if (_programs.TryGetValue(cel, out var cached))
        {
            return cached;
        }
        var program = _env.Compile(cel);
        if (_programs.Count < MaxCachedPrograms)
        {
            _programs.TryAdd(cel, program);
        }
        return program;
    }

    public (bool Valid, string Error, object Result) Test(string cel, IDictionary<string, object> facts, object item)
    {
        try
        {
            var program = _env.Compile(cel);
            var vars = _areas.ToDictionary(a => a, a => facts.TryGetValue(a, out var v) ? v : (object)new Dictionary<string, object>());
            vars["item"] = item;
            vars["params"] = new Dictionary<string, object>();
            var value = program.Eval(vars);
            return (true, null, value?.ToString());
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }

    private static CheckResult Result(Control control, Asset asset, CheckOutcome outcome, string detail) => new()
    {
        ControlId = control.Id,
        AssetType = control.AppliesTo.Asset,
        AssetKey = asset.Key,
        AssetName = asset.Name,
        Outcome = outcome,
        Detail = detail,
    };

    internal sealed record Asset(string Key, string Name, object Item);

    /// <summary>
    /// Whether the facts list every asset the control checks: the installation, or an asset list that was collected
    /// (possibly empty). A facts area that failed to collect ({ error }) or is missing doesn't.
    /// </summary>
    public static bool HasCompleteAssetList(Control control, IDictionary<string, object> facts)
    {
        var area = AssetArea(control.AppliesTo.Asset);
        return area is null || (facts.TryGetValue(area, out var list) && list is IList<object>);
    }

    internal static IList<Asset> GetAssets(Control control, IDictionary<string, object> facts)
    {
        var area = AssetArea(control.AppliesTo.Asset);
        if (area is null)
        {
            return [new Asset("installation", "Installation", null)];
        }
        if (!facts.TryGetValue(area, out var list) || list is not IList<object> items)
        {
            return [];
        }
        var assets = new List<Asset>();
        foreach (var item in items.OfType<IDictionary<string, object>>())
        {
            var key = AssetKey(item);
            if (key is null || !MatchesStore(control, key))
            {
                continue;
            }
            var name = item.TryGetValue("name", out var nm) ? nm?.ToString() : key;
            assets.Add(new Asset(key, name, item));
        }
        return assets;
    }

    // the facts area that lists the assets of a kind; null for the installation itself
    private static string AssetArea(string asset) => asset switch
    {
        "store" => "stores",
        "apiKey" => "apiKeys",
        "oauthApp" => "oauthApps",
        "package" => "packages",
        "platform" => "platformRelease",
        _ => null,
    };

    private static string AssetKey(IDictionary<string, object> item)
    {
        if (item.TryGetValue("id", out var id))
        {
            return id?.ToString();
        }
        return item.TryGetValue("name", out var n) ? n?.ToString() : null;
    }

    private static bool MatchesStore(Control control, string key) =>
        control.AppliesTo.Match is not { Count: > 0 } match
        || !match.TryGetValue("storeId", out var storeId)
        || string.Equals(storeId, key, StringComparison.OrdinalIgnoreCase);

    /// <summary>Names of the items that fail a list check, at most 20; a broken expression adds nothing rather than failing the check.</summary>
    private void AddOffenders(string cel, Dictionary<string, object> vars, IDictionary<string, object> evidence)
    {
        try
        {
            var value = GetProgram(cel).Eval(vars);
            var names = ToStrings(value).ToList();
            if (names.Count == 0)
            {
                return;
            }
            var more = names.Count > MaxOffenderNames ? $" and {names.Count - MaxOffenderNames} more" : "";
            evidence["failing"] = string.Join(", ", names.Take(MaxOffenderNames)) + more;
        }
        catch (Exception)
        {
            // evidence is a convenience; the outcome stands
        }
    }

    private static IEnumerable<string> ToStrings(object value)
    {
        if (value is null)
        {
            yield break;
        }
        if (value is string s)
        {
            yield return s;
            yield break;
        }
        if (value is System.Collections.IEnumerable items)
        {
            foreach (var item in items)
            {
                yield return item?.ToString()?.Trim('"');
            }
            yield break;
        }
        var text = value.ToString() ?? string.Empty;
        // Celly list values print as [a, b]
        foreach (var part in text.Trim('[', ']').Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            yield return part.Trim('"');
        }
    }

    /// <summary>Evidence = the fact values the rule reads, never secrets (fact providers don't collect them).</summary>
    private static Dictionary<string, object> BuildEvidence(Control control, IDictionary<string, object> facts, object item)
    {
        var evidence = new Dictionary<string, object>();
        if (item is IDictionary<string, object> itemValues)
        {
            foreach (var (k, v) in itemValues.Where(kv => kv.Value is not IDictionary<string, object> and not IList<object>).Take(MaxItemEvidenceFields))
            {
                evidence["item." + k] = v;
            }
        }
        var cel = control.Check.Cel ?? string.Empty;
        foreach (var area in control.Check.Facts ?? [])
        {
            if (facts.TryGetValue(area, out var value) && value is IDictionary<string, object> dict)
            {
                Collect(area, dict, cel, evidence, 0);
            }
        }
        return evidence;
    }

    private static void Collect(string path, IDictionary<string, object> dict, string cel, IDictionary<string, object> evidence, int depth)
    {
        foreach (var (key, value) in dict)
        {
            var childPath = path + "." + key;
            var referenced = cel.Contains(key, StringComparison.Ordinal);
            if (!referenced || evidence.Count > MaxFactEvidenceEntries)
            {
                continue;
            }
            if (value is IDictionary<string, object> child && depth < MaxFactDepth)
            {
                Collect(childPath, child, cel, evidence, depth + 1);
            }
            else if (value is not IList<object>)
            {
                evidence[childPath] = value;
            }
            else if (value is IList<object> list)
            {
                evidence[childPath] = list.Count + " items";
            }
        }
    }
}

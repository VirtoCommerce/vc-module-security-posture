using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Celly;
using Celly.Checking;
using CheckResult = VirtoCommerce.SecurityPosture.Core.Models.CheckResult;
using Celly.Types;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Evaluates control checks written in CEL (Common Expression Language) with Celly.
/// Expressions are side-effect free and see only the fact snapshot, the current asset (item) and parameters (params).</summary>
public class CelRuleEvaluator : IRuleEvaluator
{
    private static readonly string[] _areas =
    [
        "installation", "configuration", "identity", "sessions", "settings", "modules", "packages", "apiKeys",
        "oauthApps", "oauth", "signIns", "endpoints", "data", "stores", "mcp",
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

    private readonly ConcurrentDictionary<string, CelProgram> _programs = new();

    public IList<CheckResult> Evaluate(Control control, IDictionary<string, object> facts, ProfileOverride profileOverride)
    {
        var parameters = new Dictionary<string, object>(control.Parameters ?? new Dictionary<string, object>());
        if (profileOverride?.Parameters is not null)
        {
            foreach (var (k, v) in profileOverride.Parameters) parameters[k] = v;
        }
        parameters = FactJson.Normalize(parameters);

        var assets = GetAssets(control, facts);
        var results = new List<CheckResult>();
        CelProgram program;
        try
        {
            program = _programs.GetOrAdd(control.Check.Cel, cel => _env.Compile(cel));
        }
        catch (Exception ex)
        {
            return assets.Select(a => Result(control, a, CheckOutcome.Error, "The rule doesn't compile: " + ex.Message)).ToList();
        }

        foreach (var asset in assets)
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
                var value = program.Eval(vars);
                var text = value?.ToString();
                var outcome = text is "true" or "True" ? CheckOutcome.Pass
                    : text is "false" or "False" ? CheckOutcome.Fail
                    : CheckOutcome.Error;
                var result = Result(control, asset, outcome, outcome == CheckOutcome.Error ? "The rule returned " + text : null);
                result.Evidence = BuildEvidence(control, facts, asset.Item);
                if (outcome == CheckOutcome.Fail && !string.IsNullOrWhiteSpace(control.Check.Offenders))
                {
                    AddOffenders(control.Check.Offenders, vars, result.Evidence);
                }
                results.Add(result);
            }
            catch (Exception ex)
            {
                results.Add(Result(control, asset, CheckOutcome.Error, ex.Message));
            }
        }
        return results;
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

    internal static IList<Asset> GetAssets(Control control, IDictionary<string, object> facts)
    {
        var area = control.AppliesTo.Asset switch
        {
            "store" => "stores",
            "apiKey" => "apiKeys",
            "oauthApp" => "oauthApps",
            "package" => "packages",
            _ => null,
        };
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
            var key = item.TryGetValue("id", out var id) ? id?.ToString() : item.TryGetValue("name", out var n) ? n?.ToString() : null;
            var name = item.TryGetValue("name", out var nm) ? nm?.ToString() : key;
            if (key is null) continue;
            if (control.AppliesTo.Match is { Count: > 0 } match)
            {
                if (match.TryGetValue("storeId", out var storeId) && !string.Equals(storeId, key, StringComparison.OrdinalIgnoreCase)) continue;
            }
            assets.Add(new Asset(key, name, item));
        }
        return assets;
    }

    /// <summary>Names of the items that fail a list check, at most 20; a broken expression adds nothing rather than failing the check.</summary>
    private void AddOffenders(string cel, Dictionary<string, object> vars, IDictionary<string, object> evidence)
    {
        try
        {
            var value = _programs.GetOrAdd(cel, c => _env.Compile(c)).Eval(vars);
            var names = ToStrings(value).ToList();
            if (names.Count == 0) return;
            evidence["failing"] = string.Join(", ", names.Take(20)) + (names.Count > 20 ? $" and {names.Count - 20} more" : "");
        }
        catch (Exception)
        {
            // evidence is a convenience; the outcome stands
        }
    }

    private static IEnumerable<string> ToStrings(object value)
    {
        if (value is null) yield break;
        if (value is string s) { yield return s; yield break; }
        if (value is System.Collections.IEnumerable items)
        {
            foreach (var item in items) yield return item?.ToString()?.Trim('"');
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
    private static IDictionary<string, object> BuildEvidence(Control control, IDictionary<string, object> facts, object item)
    {
        var evidence = new Dictionary<string, object>();
        if (item is IDictionary<string, object> itemValues)
        {
            foreach (var (k, v) in itemValues.Where(kv => kv.Value is not IDictionary<string, object> and not IList<object>).Take(12))
            {
                evidence["item." + k] = v;
            }
        }
        var cel = control.Check.Cel ?? string.Empty;
        foreach (var area in control.Check.Facts ?? [])
        {
            if (!facts.TryGetValue(area, out var value) || value is not IDictionary<string, object> dict) continue;
            Collect(area, dict, cel, evidence, 0);
        }
        return evidence;
    }

    private static void Collect(string path, IDictionary<string, object> dict, string cel, IDictionary<string, object> evidence, int depth)
    {
        foreach (var (key, value) in dict)
        {
            var childPath = path + "." + key;
            var referenced = cel.Contains(key, StringComparison.Ordinal);
            if (!referenced || evidence.Count > 24) continue;
            if (value is IDictionary<string, object> child && depth < 3)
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

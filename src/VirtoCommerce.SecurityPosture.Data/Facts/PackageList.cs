using System;
using System.Collections.Generic;
using System.Linq;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Package name → the first version found. The loaded version is added first, so it wins.</summary>
public class PackageList
{
    private readonly Dictionary<string, Dictionary<string, object>> _items = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _items.Count;

    public Dictionary<string, object> this[string name] => _items.GetValueOrDefault(name);

    public bool Add(string name, string version, string owner, string source)
    {
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(version))
        {
            return false;
        }
        if (_items.TryGetValue(name, out var existing))
        {
            Merge(existing, version, owner);
            return false;
        }
        _items[name] = new() { ["name"] = name, ["version"] = version, ["module"] = owner, ["source"] = source, ["otherVersions"] = new List<object>() };
        return true;
    }

    private static void Merge(Dictionary<string, object> existing, string version, string owner)
    {
        // a build stamp like 10.0.0-main-538cf2f in the assembly; the package that shipped it says 10.0.0
        var current = existing["version"]?.ToString();
        if (IsBuildStampOf(current, version))
        {
            existing["version"] = version;
            return;
        }
        // the same package shipped in another version: it runs if the load order changes, so it is checked too
        var others = (List<object>)existing["otherVersions"];
        if (!string.Equals(current, version, StringComparison.OrdinalIgnoreCase)
            && !others.Cast<Dictionary<string, object>>().Any(o => string.Equals(o["version"]?.ToString(), version, StringComparison.OrdinalIgnoreCase)))
        {
            others.Add(new Dictionary<string, object> { ["version"] = version, ["module"] = owner });
        }
    }

    private static bool IsBuildStampOf(string current, string version) =>
        current is not null && current.Contains('-') && !version.Contains('-') && current.Split('-')[0] == version;

    public List<object> ToFacts() => _items.Values.Cast<object>().ToList();
}

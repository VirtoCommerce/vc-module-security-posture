using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public static class FactJson
{
    public static Dictionary<string, object> Normalize(object value)
    {
        var json = JsonSerializer.Serialize(value);
        using var doc = JsonDocument.Parse(json);
        return (Dictionary<string, object>)FromElement(doc.RootElement);
    }

    public static object FromElement(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Object => e.EnumerateObject().ToDictionary(p => p.Name, p => FromElement(p.Value)),
        JsonValueKind.Array => e.EnumerateArray().Select(FromElement).ToList(),
        JsonValueKind.String => e.GetString(),
        JsonValueKind.Number => e.TryGetInt64(out var l) ? l : e.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    /// <summary>Deep merge: dictionaries merge key by key, everything else is replaced.</summary>
    public static void Merge(IDictionary<string, object> target, IDictionary<string, object> overlay)
    {
        foreach (var (key, value) in overlay)
        {
            if (value is IDictionary<string, object> overlayChild && target.TryGetValue(key, out var existing) && existing is IDictionary<string, object> targetChild)
            {
                Merge(targetChild, overlayChild);
            }
            else
            {
                target[key] = value;
            }
        }
    }
}

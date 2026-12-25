using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>
/// Says which evidence values differ between the last passing check and the failing one, for the history of a regression:
/// "settings.global.MultiFactorAuthentication.Enabled was true, now false".
/// </summary>
public static class EvidenceChange
{
    /// <summary>How many changed values the description names at most.</summary>
    private const int MaxDescribedChanges = 3;

    public static string Describe(string passingEvidenceJson, IDictionary<string, object> failing)
    {
        if (string.IsNullOrEmpty(passingEvidenceJson) || failing is null)
        {
            return null;
        }
        Dictionary<string, JsonElement> passing;
        try
        {
            passing = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(passingEvidenceJson);
        }
        catch (JsonException)
        {
            return null;
        }
        if (passing is null)
        {
            return null;
        }

        var changes = new List<string>();
        foreach (var (key, value) in failing)
        {
            if (!passing.TryGetValue(key, out var before))
            {
                continue;
            }
            var was = Text(before);
            var now = Text(value);
            if (!string.Equals(was, now, StringComparison.Ordinal))
            {
                changes.Add($"{key} was {was}, now {now}");
            }
        }
        return changes.Count == 0 ? null : string.Join("; ", changes.Take(MaxDescribedChanges));
    }

    private static string Text(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        JsonValueKind.Null or JsonValueKind.Undefined => "empty",
        _ => element.GetRawText(),
    };

    private static string Text(object value) => value switch
    {
        null => "empty",
        bool b => b ? "true" : "false",
        JsonElement e => Text(e),
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture),
    };
}

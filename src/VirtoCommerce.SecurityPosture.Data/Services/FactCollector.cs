using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class FactCollector(IEnumerable<IFactProvider> providers, IEmulatorService emulator, ILogger<FactCollector> logger) : IFactCollector
{
    public async Task<IDictionary<string, object>> CollectAsync(string scenarioId, CancellationToken cancellationToken)
    {
        var facts = new Dictionary<string, object>();
        foreach (var provider in providers)
        {
            try
            {
                facts[provider.Area] = await provider.CollectAsync(cancellationToken);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Security Posture: facts of area {Area} could not be collected", provider.Area);
                facts[provider.Area] = new Dictionary<string, object> { ["error"] = ex.Message };
            }
        }

        // Normalize to the CEL value model: dictionaries, lists, long, double, bool, string.
        var normalized = FactJson.Normalize(facts);

        if (!string.IsNullOrEmpty(scenarioId))
        {
            var overlay = emulator.GetOverlay(scenarioId);
            if (overlay is not null)
            {
                FactJson.Merge(normalized, FactJson.Normalize(overlay));
            }
        }
        return normalized;
    }

    public string Hash(IDictionary<string, object> facts)
    {
        var json = JsonSerializer.Serialize(facts);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }
}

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

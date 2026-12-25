using System;
using System.Collections.Generic;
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

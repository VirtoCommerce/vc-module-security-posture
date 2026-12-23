using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IFactCollector
{
    /// <summary>Snapshot of every fact area, with the active emulator scenario applied when the emulator is on.</summary>
    Task<IDictionary<string, object>> CollectAsync(string scenarioId, CancellationToken cancellationToken);
    string Hash(IDictionary<string, object> facts);
}

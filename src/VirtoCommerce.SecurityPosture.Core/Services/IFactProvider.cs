using System.Threading;
using System.Threading.Tasks;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>Collects one area of facts about the installation, read only.</summary>
public interface IFactProvider
{
    string Area { get; }
    Task<object> CollectAsync(CancellationToken cancellationToken);
}

using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Installed modules and the NuGet packages they ship.</summary>
public class ModuleFactProvider(IModuleService moduleService) : IFactProvider
{
    public string Area => "modules";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var modules = moduleService.GetInstalledModules()
            .GroupBy(m => m.Id).ToDictionary(g => g.Key, g => (object)g.First().Version.ToString());
        return Task.FromResult<object>(modules);
    }
}

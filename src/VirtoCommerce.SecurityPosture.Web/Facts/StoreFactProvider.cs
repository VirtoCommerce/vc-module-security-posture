using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.StoreModule.Core.Model.Search;
using VirtoCommerce.StoreModule.Core.Services;

namespace VirtoCommerce.SecurityPosture.Web.Facts;

/// <summary>Stores and their security-relevant settings. Registered only when the Store module is installed.</summary>
public class StoreFactProvider(System.IServiceProvider services, ISettingsManager settingsManager) : IFactProvider
{
    private static readonly string[] _settingNames = ["MultiFactorAuthentication.StoreMode", "Stores.EmailVerificationEnabled", "Stores.EmailVerificationRequired"];

    public string Area => "stores";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        using var scope = services.CreateScope();
        var search = scope.ServiceProvider.GetRequiredService<IStoreSearchService>();
        var stores = await search.SearchAsync(new StoreSearchCriteria { Take = 200 });
        var result = new List<object>();
        foreach (var store in stores.Results)
        {
            var settings = new Dictionary<string, object>();
            foreach (var name in _settingNames)
            {
                try
                {
                    var setting = await settingsManager.GetObjectSettingAsync(name, "Store", store.Id);
                    settings[name] = setting.Value ?? setting.DefaultValue;
                }
                catch
                {
                    // the setting isn't registered (its module isn't installed)
                }
            }
            result.Add(new Dictionary<string, object> { ["id"] = store.Id, ["name"] = store.Name, ["settings"] = settings });
        }
        return result;
    }
}

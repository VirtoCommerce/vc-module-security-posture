using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Security;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>
/// Loads the current state of what a guarded operation changes, before it runs. The platform implementation reads the
/// platform's user and role managers, the API key service, OpenIddict and the settings manager.
/// </summary>
public interface IGuardStateLoader
{
    Task<ApplicationUser> FindUserByIdAsync(string id);
    Task<ApplicationUser> FindUserByNameAsync(string userName);

    /// <summary>A role by id, else by name; null when neither finds one.</summary>
    Task<GuardRoleInfo> FindRoleAsync(string id, string name);

    Task<UserApiKey> FindApiKeyAsync(string id);
    Task<GuardOAuthAppInfo> FindOAuthAppAsync(string clientId);

    /// <summary>Current global values of the named settings (unknown names are left out).</summary>
    Task<IDictionary<string, object>> GetSettingValuesAsync(IList<string> names);
}

using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Security;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>A role as the guard sees it: its name and permission names.</summary>
public class GuardRoleInfo
{
    public string Id { get; set; }
    public string Name { get; set; }
    public IList<string> Permissions { get; set; } = [];
    public bool Privileged => GuardPrivileges.IsPrivilegedRole(Permissions);
}

/// <summary>An OAuth application as the guard sees it.</summary>
public class GuardOAuthAppInfo
{
    public string ClientId { get; set; }
    public IList<string> GrantTypes { get; set; } = [];
    public IList<string> RedirectUris { get; set; } = [];
    public bool RequirePkce { get; set; }
}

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

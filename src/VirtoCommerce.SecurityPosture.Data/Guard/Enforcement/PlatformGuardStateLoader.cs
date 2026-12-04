using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>
/// Reads the current state through the platform's own services: the user and role managers (cached by the platform),
/// the API key service, OpenIddict's application manager and the settings manager.
/// </summary>
public class PlatformGuardStateLoader(IServiceProvider services) : IGuardStateLoader
{
    public Task<ApplicationUser> FindUserByIdAsync(string id) =>
        string.IsNullOrEmpty(id) ? Task.FromResult<ApplicationUser>(null) : UserManager.FindByIdAsync(id);

    public Task<ApplicationUser> FindUserByNameAsync(string userName) =>
        string.IsNullOrEmpty(userName) ? Task.FromResult<ApplicationUser>(null) : UserManager.FindByNameAsync(userName);

    public async Task<GuardRoleInfo> FindRoleAsync(string id, string name)
    {
        var roles = services.GetRequiredService<RoleManager<Role>>();
        var role = string.IsNullOrEmpty(id) ? null : await roles.FindByIdAsync(id);
        if (role is null && !string.IsNullOrEmpty(name))
        {
            role = await roles.FindByNameAsync(name);
        }
        return role is null ? null : ToInfo(role);
    }

    public Task<UserApiKey> FindApiKeyAsync(string id) =>
        string.IsNullOrEmpty(id) ? Task.FromResult<UserApiKey>(null) : services.GetRequiredService<IUserApiKeyService>().GetApiKeyByIdAsync(id);

    public async Task<GuardOAuthAppInfo> FindOAuthAppAsync(string clientId)
    {
        var manager = services.GetService<IOpenIddictApplicationManager>();
        var app = manager is null || string.IsNullOrWhiteSpace(clientId) ? null : await manager.FindByClientIdAsync(clientId);
        if (app is null)
        {
            return null;
        }
        var permissions = await manager.GetPermissionsAsync(app);
        var requirements = await manager.GetRequirementsAsync(app);
        var redirectUris = await manager.GetRedirectUrisAsync(app);
        return new GuardOAuthAppInfo
        {
            ClientId = clientId,
            GrantTypes = GrantTypesOf(permissions),
            RedirectUris = redirectUris.ToList(),
            RequirePkce = requirements.Contains(OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange),
        };
    }

    public async Task<IDictionary<string, object>> GetSettingValuesAsync(IList<string> names)
    {
        var result = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        if (names is null || names.Count == 0)
        {
            return result;
        }
        var settings = services.GetRequiredService<ISettingsManager>();
        foreach (var name in names)
        {
            try
            {
                var entry = await settings.GetObjectSettingAsync(name);
                if (entry is not null)
                {
                    result[name] = entry.Value;
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // a name the platform doesn't know: it has no current value
            }
        }
        return result;
    }

    public static IList<string> GrantTypesOf(IEnumerable<string> permissions) =>
        (permissions ?? [])
            .Where(p => p.StartsWith(OpenIddictConstants.Permissions.Prefixes.GrantType, StringComparison.Ordinal))
            .Select(p => p[OpenIddictConstants.Permissions.Prefixes.GrantType.Length..])
            .ToList();

    public static GuardRoleInfo ToInfo(Role role) => new()
    {
        Id = role.Id,
        Name = role.Name,
        Permissions = role.Permissions?.Select(p => p.Name).Where(n => !string.IsNullOrEmpty(n)).ToList() ?? [],
    };

    private UserManager<ApplicationUser> UserManager => services.GetRequiredService<UserManager<ApplicationUser>>();
}

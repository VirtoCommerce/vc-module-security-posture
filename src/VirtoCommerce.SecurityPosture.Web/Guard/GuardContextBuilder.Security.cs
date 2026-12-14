using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using OpenIddict.Abstractions;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>Users, roles, API keys and OAuth applications.</summary>
public partial class GuardContextBuilder
{
    private const string NameKey = "name";
    private const string PermissionsKey = "permissions";
    private const string StateKey = "state";
    private const string AddedPrivilegedPermissionsKey = "addedPrivilegedPermissions";
    private const string IsActiveKey = "isActive";
    private const string OwnerPrivilegedKey = "ownerPrivileged";
    private const string ClientIdKey = "clientId";
    private const string GrantTypesKey = "grantTypes";
    private const string RedirectUrisKey = "redirectUris";
    private const string RequirePkceKey = "requirePkce";
    private const string AddedRedirectUrisKey = "addedRedirectUris";

    // ---- users ----

    private async Task<GuardContext> UserSaveAsync(ApplicationUser user, GuardEndpointKind kind)
    {
        if (user is null)
        {
            return null;
        }
        var existing = kind == GuardEndpointKind.UserCreate ? null : await FindUserAsync(user.Id, user.UserName);
        if (kind == GuardEndpointKind.UserUpdate && existing is null)
        {
            // the platform refuses to update a user it doesn't have
            return null;
        }

        var state = existing is null ? GuardUserStates.Added : GuardUserStates.Modified;
        var oldRoles = existing is null ? [] : await GuardUserStates.ResolveRolesAsync(loader, existing.Roles);
        // no roles posted: the platform keeps the stored ones
        var newRoles = user.Roles is null ? oldRoles : await GuardUserStates.ResolveRolesAsync(loader, user.Roles);

        var oldMap = existing is null ? GuardUserStates.Empty() : GuardUserStates.ToMap(existing, oldRoles, state);
        var newMap = GuardUserStates.ToMap(user, newRoles, state);
        // lockout end isn't changed through this endpoint
        newMap[GuardUserStates.Locked] = oldMap[GuardUserStates.Locked];
        GuardUserStates.AddRoleDiff(newMap, oldRoles, newRoles);

        return UserContext(user.UserName, oldMap, newMap);
    }

    private async Task<IList<GuardContext>> UserDeleteAsync(string[] names)
    {
        var contexts = new List<GuardContext>();
        foreach (var name in (names ?? []).Where(n => !string.IsNullOrEmpty(n)))
        {
            var existing = await loader.FindUserByNameAsync(name);
            if (existing is null)
            {
                continue;
            }
            var roles = await GuardUserStates.ResolveRolesAsync(loader, existing.Roles);
            var oldMap = GuardUserStates.ToMap(existing, roles, GuardUserStates.Deleted);
            var newMap = GuardUserStates.ToMap(existing, roles, GuardUserStates.Deleted);
            GuardUserStates.AddRoleDiff(newMap, roles, roles);
            var context = UserContext(existing.UserName, oldMap, newMap);
            if (context is not null)
            {
                contexts.Add(context);
            }
        }
        return contexts;
    }

    private async Task<GuardContext> UserLockAsync(string id, bool locked)
    {
        var existing = await loader.FindUserByIdAsync(id);
        if (existing is null)
        {
            return null;
        }
        var roles = await GuardUserStates.ResolveRolesAsync(loader, existing.Roles);
        var oldMap = GuardUserStates.ToMap(existing, roles, GuardUserStates.Modified);
        var newMap = GuardUserStates.ToMap(existing, roles, GuardUserStates.Modified);
        newMap[GuardUserStates.Locked] = locked;
        GuardUserStates.AddRoleDiff(newMap, roles, roles);
        var context = UserContext(existing.UserName, oldMap, newMap);
        if (context is not null)
        {
            context.Summary = $"{(locked ? "Lock" : "Unlock")} user {existing.UserName}";
        }
        return context;
    }

    /// <summary>Null for storefront customer accounts: the guard never stops those.</summary>
    private static GuardContext UserContext(string userName, IDictionary<string, object> oldMap, IDictionary<string, object> newMap)
    {
        var state = newMap[GuardUserStates.State] as string;
        var entryState = state switch
        {
            GuardUserStates.Added => Platform.Core.Common.EntryState.Added,
            GuardUserStates.Deleted => Platform.Core.Common.EntryState.Deleted,
            _ => Platform.Core.Common.EntryState.Modified,
        };
        if (GuardUserChangeDetector.IsCustomerNoise(entryState, oldMap, newMap))
        {
            return null;
        }
        return NewContext(userName, oldMap, newMap, GuardUserStates.Describe(newMap, oldMap, userName));
    }

    private async Task<GuardContext> PasswordAsync(string userName, string actor)
    {
        // a user's own password is not guarded
        if (string.IsNullOrEmpty(userName) || string.Equals(userName, actor, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        var target = await loader.FindUserByNameAsync(userName);
        if (target is null)
        {
            return null;
        }
        var roles = await GuardUserStates.ResolveRolesAsync(loader, target.Roles);
        var oldMap = GuardUserStates.ToShortMap(target, roles);
        var newMap = GuardUserStates.ToShortMap(target, roles);
        return NewContext(target.UserName, oldMap, newMap, $"Set the password of {target.UserName}");
    }

    private async Task<ApplicationUser> FindUserAsync(string id, string userName) =>
        await loader.FindUserByIdAsync(id) ?? await loader.FindUserByNameAsync(userName);

    // ---- roles ----

    private async Task<GuardContext> RoleSaveAsync(Role role)
    {
        if (role is null)
        {
            return null;
        }
        // the platform looks a role up by id when one is given, otherwise by name
        var existing = await loader.FindRoleAsync(role.Id, string.IsNullOrEmpty(role.Id) ? role.Name : null);
        var state = existing is null ? GuardUserStates.Added : GuardUserStates.Modified;
        var oldPermissions = existing?.Permissions ?? [];
        var newPermissions = PostedPermissions(role, oldPermissions);

        var oldMap = StoredRoleMap(existing, oldPermissions, state);
        var newMap = RoleMap(role.Name ?? existing?.Name ?? string.Empty, newPermissions, state);
        var added = newPermissions.Except(oldPermissions, StringComparer.OrdinalIgnoreCase).Where(GuardPrivileges.IsPrivilegedPermission).ToList();
        newMap[AddedPrivilegedPermissionsKey] = List(added);

        var name = newMap[NameKey] as string;
        return NewContext(name, oldMap, newMap, RoleSaveSummary(existing is null, name, added));
    }

    // no permissions posted: the platform keeps the stored ones
    private static List<string> PostedPermissions(Role role, IList<string> oldPermissions) =>
        role.Permissions?.Select(p => p?.Name).Where(n => !string.IsNullOrEmpty(n)).ToList() ?? oldPermissions.ToList();

    // a new role has no stored state: an empty name and state
    private static Dictionary<string, object> StoredRoleMap(GuardRoleInfo existing, IList<string> oldPermissions, string state) =>
        RoleMap(existing?.Name ?? string.Empty, oldPermissions, existing is null ? string.Empty : state);

    private static string RoleSaveSummary(bool isNew, string name, List<string> added)
    {
        var verb = isNew ? "Create" : "Change";
        var detail = added.Count == 0 ? string.Empty : $": add {string.Join(", ", added)}";
        return $"{verb} role {name}{detail}";
    }

    private async Task<IList<GuardContext>> RoleDeleteAsync(string[] ids)
    {
        var contexts = new List<GuardContext>();
        foreach (var id in (ids ?? []).Where(i => !string.IsNullOrEmpty(i)))
        {
            var existing = await loader.FindRoleAsync(id, null);
            if (existing is null)
            {
                continue;
            }
            var oldMap = RoleMap(existing.Name, existing.Permissions, GuardUserStates.Deleted);
            var newMap = RoleMap(existing.Name, existing.Permissions, GuardUserStates.Deleted);
            newMap[AddedPrivilegedPermissionsKey] = new List<object>();
            contexts.Add(NewContext(existing.Name, oldMap, newMap, $"Delete role {existing.Name}"));
        }
        return contexts;
    }

    private static Dictionary<string, object> RoleMap(string name, IEnumerable<string> permissions, string state) => new()
    {
        [NameKey] = name ?? string.Empty,
        [PermissionsKey] = List(permissions),
        [StateKey] = state,
    };

    // ---- API keys ----

    private async Task<GuardContext> ApiKeySaveAsync(UserApiKey key)
    {
        if (key is null)
        {
            return null;
        }
        var stored = await loader.FindApiKeyAsync(key.Id);
        var owner = await FindApiKeyOwnerAsync(key, stored);
        var ownerPrivileged = await IsPrivilegedAsync(owner);
        var userName = ApiKeyUserName(owner, key, stored);

        var oldMap = stored is null
            ? ApiKeyMap(string.Empty, false, false)
            : ApiKeyMap(userName, stored.IsActive, ownerPrivileged);
        var newMap = ApiKeyMap(userName, key.IsActive, ownerPrivileged);
        var verb = stored is null ? "Create" : "Change";
        // the key's owner is the target: a new key gets its id from the platform, so a repeated request after approval matches
        return NewContext(userName, oldMap, newMap, $"{verb} an API key of {userName}");
    }

    // the posted key names its owner; a key saved without one keeps the stored owner
    private Task<ApplicationUser> FindApiKeyOwnerAsync(UserApiKey key, UserApiKey stored) =>
        FindUserAsync(key.UserId ?? stored?.UserId, key.UserName ?? stored?.UserName);

    private static string ApiKeyUserName(ApplicationUser owner, UserApiKey key, UserApiKey stored) =>
        owner?.UserName ?? key.UserName ?? stored?.UserName ?? string.Empty;

    private async Task<GuardContext> ApiKeyRegenerateAsync(string keyId)
    {
        var stored = await loader.FindApiKeyAsync(keyId);
        if (stored is null)
        {
            return null;
        }
        var owner = await FindUserAsync(stored.UserId, stored.UserName);
        var ownerPrivileged = await IsPrivilegedAsync(owner);
        var userName = owner?.UserName ?? stored.UserName ?? string.Empty;
        var oldMap = ApiKeyMap(userName, stored.IsActive, ownerPrivileged);
        var newMap = ApiKeyMap(userName, stored.IsActive, ownerPrivileged);
        return NewContext(userName, oldMap, newMap, $"Regenerate an API key of {userName}");
    }

    private async Task<bool> IsPrivilegedAsync(ApplicationUser user)
    {
        if (user is null)
        {
            return false;
        }
        var roles = await GuardUserStates.ResolveRolesAsync(loader, user.Roles);
        return GuardUserStates.IsPrivileged(user, roles);
    }

    private static Dictionary<string, object> ApiKeyMap(string userName, bool isActive, bool ownerPrivileged) => new()
    {
        [GuardUserStates.UserName] = userName,
        [IsActiveKey] = isActive,
        [OwnerPrivilegedKey] = ownerPrivileged,
    };

    // ---- OAuth applications ----

    private async Task<GuardContext> OAuthAppSaveAsync(OpenIddictApplicationDescriptor descriptor)
    {
        if (descriptor is null)
        {
            return null;
        }
        var stored = string.IsNullOrWhiteSpace(descriptor.ClientId) ? null : await loader.FindOAuthAppAsync(descriptor.ClientId);
        var newApp = new GuardOAuthAppInfo
        {
            ClientId = descriptor.ClientId ?? string.Empty,
            GrantTypes = PlatformGuardStateLoader.GrantTypesOf(descriptor.Permissions),
            RedirectUris = descriptor.RedirectUris.Select(u => u.OriginalString).ToList(),
            RequirePkce = descriptor.Requirements.Contains(OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange),
        };

        var oldMap = OAuthAppMap(stored ?? new GuardOAuthAppInfo { ClientId = string.Empty });
        var newMap = OAuthAppMap(newApp);
        var before = new HashSet<string>((stored?.RedirectUris ?? []).Select(NormalizeUri), StringComparer.OrdinalIgnoreCase);
        newMap[AddedRedirectUrisKey] = List(newApp.RedirectUris.Where(u => !before.Contains(NormalizeUri(u))));

        var verb = stored is null ? "Create" : "Change";
        return NewContext(newApp.ClientId, oldMap, newMap, $"{verb} OAuth application {newApp.ClientId}");
    }

    private static Dictionary<string, object> OAuthAppMap(GuardOAuthAppInfo app) => new()
    {
        [ClientIdKey] = app.ClientId ?? string.Empty,
        [GrantTypesKey] = List(app.GrantTypes),
        [RedirectUrisKey] = List(app.RedirectUris),
        [RequirePkceKey] = app.RequirePkce,
    };

    private static string NormalizeUri(string uri) => (uri ?? string.Empty).Trim().TrimEnd('/');
}

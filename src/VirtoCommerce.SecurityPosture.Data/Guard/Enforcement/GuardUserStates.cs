using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Security;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>
/// The `old` / `new` maps of user operations. A create has an `old` with the same keys and empty values; `new` also
/// carries the roles that are added (`addedRoles`) and the privileged ones among them (`addedPrivilegedRoles`).
/// </summary>
public static class GuardUserStates
{
    public const string Added = "Added";
    public const string Modified = "Modified";
    public const string Deleted = "Deleted";

    public const string UserName = "userName";
    public const string UserType = "userType";
    public const string IsAdministrator = "isAdministrator";
    public const string Roles = "roles";
    public const string Privileged = "privileged";
    public const string LockoutEnabled = "lockoutEnabled";
    public const string TwoFactorEnabled = "twoFactorEnabled";
    public const string Email = "email";
    public const string State = "state";
    public const string Locked = "locked";
    public const string AddedRoles = "addedRoles";
    public const string AddedPrivilegedRoles = "addedPrivilegedRoles";

    /// <summary>The roles of a user with their permissions, looked up by id or name (the posted roles may carry neither permissions nor ids).</summary>
    public static async Task<IList<GuardRoleInfo>> ResolveRolesAsync(IGuardStateLoader loader, IEnumerable<Role> roles)
    {
        var result = new List<GuardRoleInfo>();
        foreach (var role in roles ?? [])
        {
            if (role is null)
            {
                continue;
            }
            var info = await loader.FindRoleAsync(role.Id, role.Name) ?? PlatformGuardStateLoader.ToInfo(role);
            result.Add(info);
        }
        return result;
    }

    public static bool IsPrivileged(ApplicationUser user, IEnumerable<GuardRoleInfo> roles) =>
        user?.IsAdministrator == true || roles?.Any(r => r.Privileged) == true;

    /// <summary>The full user map: userName, userType, isAdministrator, roles[], privileged, lockoutEnabled, twoFactorEnabled, email, locked, state.</summary>
    public static IDictionary<string, object> ToMap(ApplicationUser user, IList<GuardRoleInfo> roles, string state)
    {
        return new Dictionary<string, object>
        {
            [UserName] = user.UserName ?? string.Empty,
            [UserType] = user.UserType ?? string.Empty,
            [IsAdministrator] = user.IsAdministrator,
            [Roles] = RoleNames(roles),
            [Privileged] = IsPrivileged(user, roles),
            [LockoutEnabled] = user.LockoutEnabled,
            [TwoFactorEnabled] = user.TwoFactorEnabled,
            [Email] = user.Email ?? string.Empty,
            [Locked] = IsLocked(user),
            [State] = state ?? string.Empty,
        };
    }

    /// <summary>The `old` map of a create: the same keys, empty values.</summary>
    public static IDictionary<string, object> Empty() => new Dictionary<string, object>
    {
        [UserName] = string.Empty,
        [UserType] = string.Empty,
        [IsAdministrator] = false,
        [Roles] = new List<object>(),
        [Privileged] = false,
        [LockoutEnabled] = false,
        [TwoFactorEnabled] = false,
        [Email] = string.Empty,
        [Locked] = false,
        [State] = string.Empty,
    };

    /// <summary>The short map of password and impersonation operations: userName, userType, isAdministrator, privileged.</summary>
    public static IDictionary<string, object> ToShortMap(ApplicationUser user, IList<GuardRoleInfo> roles) => new Dictionary<string, object>
    {
        [UserName] = user.UserName ?? string.Empty,
        [UserType] = user.UserType ?? string.Empty,
        [IsAdministrator] = user.IsAdministrator,
        [Privileged] = IsPrivileged(user, roles),
    };

    /// <summary>Adds `addedRoles` and `addedPrivilegedRoles` (by role name) to the `new` map.</summary>
    public static void AddRoleDiff(IDictionary<string, object> newMap, IList<GuardRoleInfo> oldRoles, IList<GuardRoleInfo> newRoles)
    {
        var before = new HashSet<string>((oldRoles ?? []).Select(r => r.Name ?? r.Id), StringComparer.OrdinalIgnoreCase);
        var added = (newRoles ?? []).Where(r => !before.Contains(r.Name ?? r.Id)).ToList();
        newMap[AddedRoles] = added.Select(r => (object)(r.Name ?? r.Id)).ToList();
        newMap[AddedPrivilegedRoles] = added.Where(r => r.Privileged).Select(r => (object)(r.Name ?? r.Id)).ToList();
    }

    /// <summary>
    /// A storefront registration: a new (or still) Customer account, not an administrator, with no privileged role.
    /// The guard never stops those.
    /// </summary>
    public static bool IsPlainCustomer(IDictionary<string, object> map) =>
        map is not null && GuardPrivileges.IsCustomer(TextOf(map, UserType)) && !IsTrue(map, IsAdministrator) && !IsTrue(map, Privileged);

    private static string TextOf(IDictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var value) ? value as string : null;

    private static bool IsTrue(IDictionary<string, object> map, string key) =>
        map.TryGetValue(key, out var value) && value is true;

    public static string Describe(IDictionary<string, object> newMap, IDictionary<string, object> oldMap, string userName)
    {
        var state = newMap.TryGetValue(State, out var s) ? s as string : null;
        if (state == Added)
        {
            return $"Create user {userName}";
        }
        if (state == Deleted)
        {
            return $"Delete user {userName}";
        }
        var parts = ChangeParts(newMap, oldMap);
        return parts.Count == 0 ? $"Change user {userName}" : $"Change user {userName}: {string.Join("; ", parts)}";
    }

    // what an approver needs to see: the security-relevant differences, not the whole account
    private static List<string> ChangeParts(IDictionary<string, object> newMap, IDictionary<string, object> oldMap)
    {
        var parts = new List<string>();
        var oldType = oldMap.TryGetValue(UserType, out var ot) ? ot as string : null;
        var newType = newMap.TryGetValue(UserType, out var nt) ? nt as string : null;
        if (!string.IsNullOrEmpty(newType) && !string.Equals(oldType, newType, StringComparison.OrdinalIgnoreCase))
        {
            parts.Add($"account type {oldType} → {newType}");
        }
        if (newMap[IsAdministrator] is true && oldMap[IsAdministrator] is not true)
        {
            parts.Add("make an Administrator");
        }
        if (newMap.TryGetValue(AddedPrivilegedRoles, out var roles) && roles is IList<object> { Count: > 0 } list)
        {
            parts.Add($"assign {string.Join(", ", list)}");
        }
        AddTurnedOff(parts, newMap, oldMap, TwoFactorEnabled, "turn off two-factor sign-in");
        AddTurnedOff(parts, newMap, oldMap, LockoutEnabled, "turn off lockout");
        return parts;
    }

    private static void AddTurnedOff(List<string> parts, IDictionary<string, object> newMap, IDictionary<string, object> oldMap, string key, string text)
    {
        if (oldMap.TryGetValue(key, out var was) && was is true && newMap.TryGetValue(key, out var now) && now is false)
        {
            parts.Add(text);
        }
    }

    private static List<object> RoleNames(IEnumerable<GuardRoleInfo> roles) =>
        (roles ?? []).Select(r => (object)(r.Name ?? r.Id)).ToList();

    private static bool IsLocked(ApplicationUser user) => user.LockoutEnd.HasValue && user.LockoutEnd.Value > DateTimeOffset.UtcNow;
}

using System;
using System.Collections.Generic;
using System.Linq;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>
/// What the guard calls privileged, and which setting names are security settings. A role is privileged when one of its
/// permissions lets it manage security, modules, settings or the guard itself; a user when it is an administrator or has
/// a privileged role.
/// </summary>
public static class GuardPrivileges
{
    public const string SecurityPermissionPrefix = "platform:security:";
    public const string ModulePermissionPrefix = "platform:module:";
    public const string SettingUpdatePermission = "platform:setting:update";
    public const string PostureManagePermission = "security-posture:manage";
    public const string PostureApprovePermission = "security-posture:approve";

    public const string GuardSettingPrefix = "SecurityPosture.Guard.";
    public const string GuardLevelSetting = "SecurityPosture.Guard.Level";
    public const string GuardLockdownUntilSetting = "SecurityPosture.Guard.LockdownUntil";
    public const string GuardBreakGlassSetting = "SecurityPosture.Guard.BreakGlassUsers";
    public const string GuardCustomModeSetting = "SecurityPosture.Guard.CustomMode";
    public const string GuardCustomActionsSetting = "SecurityPosture.Guard.CustomActions";

    public const string CustomerUserType = "Customer";

    private static readonly string[] PrivilegedPrefixes = [SecurityPermissionPrefix, ModulePermissionPrefix];
    private static readonly string[] PrivilegedNames = [SettingUpdatePermission, PostureManagePermission, PostureApprovePermission];

    private static readonly string[] SecuritySettingPrefixes =
    [
        "VirtoCommerce.Platform.Security.",
        "Security.",
        "VirtoCommerce.Platform.Authorization",
        "Authorization.",
        "SecurityPosture.",
    ];

    public static bool IsPrivilegedPermission(string permission)
    {
        if (string.IsNullOrEmpty(permission))
        {
            return false;
        }
        return PrivilegedPrefixes.Any(p => permission.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            || PrivilegedNames.Any(n => string.Equals(permission, n, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsPrivilegedRole(IEnumerable<string> permissions) => permissions?.Any(IsPrivilegedPermission) == true;

    public static bool IsSecuritySetting(string name) =>
        !string.IsNullOrEmpty(name) && SecuritySettingPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    /// <summary>The guard's own settings (break-glass, trusted clients, limits): changing them needs approval (VC-GUARD-014).</summary>
    public static bool IsGuardSetting(string name) =>
        !string.IsNullOrEmpty(name) && name.StartsWith(GuardSettingPrefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>The guard's state (level, lockdown end): changed only through the Guard API, so lowering it keeps the four-eyes rule.</summary>
    public static bool IsGuardStateSetting(string name) =>
        string.Equals(name, GuardLevelSetting, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, GuardLockdownUntilSetting, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, GuardCustomModeSetting, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, GuardCustomActionsSetting, StringComparison.OrdinalIgnoreCase);

    public static bool IsCustomer(string userType) => string.Equals(userType, CustomerUserType, StringComparison.OrdinalIgnoreCase);

    /// <summary>Comma-separated list from a setting, trimmed, empty entries dropped.</summary>
    public static IList<string> SplitList(string value) =>
        (value ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

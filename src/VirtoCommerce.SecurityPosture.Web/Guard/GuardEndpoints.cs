using System;
using System.Collections.Generic;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>The platform endpoints the guard filter checks.</summary>
public enum GuardEndpointKind
{
    UserCreate,
    UserUpdate,
    UserDelete,
    UserLock,
    UserUnlock,
    UserResetPassword,
    UserChangePassword,
    RoleUpdate,
    RoleDelete,
    ApiKeySave,
    ApiKeyRegenerate,
    OAuthAppSave,
    ModuleInstall,
    ModuleUpdate,
    ModuleUninstall,
    SettingsSave,
    SettingsV2Save,
}

public record GuardEndpoint(GuardEndpointKind Kind, string Operation)
{
    /// <summary>Changes to users, roles, keys and apps: rate limited per user at level 2 and above.</summary>
    public bool IsSecurityApi => ChangesUsers || ChangesCredentials;

    public bool ChangesUsers => Operation is GuardOperations.UserChanging or GuardOperations.UserPassword;

    /// <summary>Roles, API keys and OAuth applications: what gives access besides the users themselves.</summary>
    private bool ChangesCredentials => Operation is GuardOperations.RoleChanging or GuardOperations.ApiKeySaving or GuardOperations.OAuthAppSaving;
}

/// <summary>
/// Recognises the guarded platform endpoints by HTTP method and attribute route template (the controller route plus the
/// action route, as ASP.NET Core reports it in <c>AttributeRouteInfo.Template</c>).
/// </summary>
public static class GuardEndpoints
{
    private const string Security = "api/platform/security/";
    private const string Modules = "api/platform/modules/";

    private static readonly Dictionary<string, GuardEndpoint> Table = new(StringComparer.OrdinalIgnoreCase)
    {
        [Key("POST", Security + "users/create")] = new(GuardEndpointKind.UserCreate, GuardOperations.UserChanging),
        [Key("PUT", Security + "users")] = new(GuardEndpointKind.UserUpdate, GuardOperations.UserChanging),
        [Key("DELETE", Security + "users")] = new(GuardEndpointKind.UserDelete, GuardOperations.UserChanging),
        [Key("POST", Security + "users/{id}/lock")] = new(GuardEndpointKind.UserLock, GuardOperations.UserChanging),
        [Key("POST", Security + "users/{id}/unlock")] = new(GuardEndpointKind.UserUnlock, GuardOperations.UserChanging),
        [Key("POST", Security + "users/{userName}/resetpassword")] = new(GuardEndpointKind.UserResetPassword, GuardOperations.UserPassword),
        [Key("POST", Security + "users/{userName}/changepassword")] = new(GuardEndpointKind.UserChangePassword, GuardOperations.UserPassword),
        [Key("PUT", Security + "roles")] = new(GuardEndpointKind.RoleUpdate, GuardOperations.RoleChanging),
        [Key("DELETE", Security + "roles")] = new(GuardEndpointKind.RoleDelete, GuardOperations.RoleChanging),
        [Key("POST", Security + "users/apikeys")] = new(GuardEndpointKind.ApiKeySave, GuardOperations.ApiKeySaving),
        [Key("PUT", Security + "users/apikeys")] = new(GuardEndpointKind.ApiKeySave, GuardOperations.ApiKeySaving),
        [Key("POST", Security + "users/apikeys/{keyId}/regenerate")] = new(GuardEndpointKind.ApiKeyRegenerate, GuardOperations.ApiKeySaving),
        [Key("POST", "api/platform/oauthapps")] = new(GuardEndpointKind.OAuthAppSave, GuardOperations.OAuthAppSaving),
        [Key("POST", Modules + "install")] = new(GuardEndpointKind.ModuleInstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "install/v2")] = new(GuardEndpointKind.ModuleInstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "{moduleId}/install")] = new(GuardEndpointKind.ModuleInstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "{moduleId}/versions/{version}/install")] = new(GuardEndpointKind.ModuleInstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "update")] = new(GuardEndpointKind.ModuleUpdate, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "update/v2")] = new(GuardEndpointKind.ModuleUpdate, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "uninstall")] = new(GuardEndpointKind.ModuleUninstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "uninstall/v2")] = new(GuardEndpointKind.ModuleUninstall, GuardOperations.ModuleChanging),
        [Key("POST", Modules + "{moduleId}/uninstall")] = new(GuardEndpointKind.ModuleUninstall, GuardOperations.ModuleChanging),
        [Key("POST", "api/platform/settings")] = new(GuardEndpointKind.SettingsSave, GuardOperations.SettingSaving),
        [Key("POST", "api/platform/settings/v2/global/values")] = new(GuardEndpointKind.SettingsV2Save, GuardOperations.SettingSaving),
    };

    /// <summary>The guarded endpoint for a method and route template, or null.</summary>
    public static GuardEndpoint Match(string method, string template)
    {
        if (string.IsNullOrEmpty(method) || template is null)
        {
            return null;
        }
        return Table.GetValueOrDefault(Key(method, template.Trim('/')));
    }

    private static string Key(string method, string template) => $"{method.ToUpperInvariant()} {template}";
}

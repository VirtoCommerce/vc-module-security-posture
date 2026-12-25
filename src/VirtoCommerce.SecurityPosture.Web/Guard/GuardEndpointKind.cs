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

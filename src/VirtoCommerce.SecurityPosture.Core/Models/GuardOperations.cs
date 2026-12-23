namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The operations the guard sees. Names are the `on:` values of guard rules.</summary>
public static class GuardOperations
{
    public const string UserChanging = "user.changing";          // create, update, delete of a platform user (old and new state)
    public const string UserPassword = "user.password";          // an administrator sets or resets another user's password
    public const string RoleChanging = "role.changing";          // role created, updated (permissions) or deleted
    public const string ApiKeySaving = "apikey.saving";          // API key created, changed, regenerated or re-activated
    public const string OAuthAppSaving = "oauthapp.saving";      // OAuth application created or changed
    public const string ModuleChanging = "module.changing";      // module install, update, uninstall
    public const string SettingSaving = "setting.saving";        // global setting values saved
    public const string Impersonation = "user.impersonating";    // sign in on behalf of another user
    public const string SignIn = "user.signin";                  // password sign-in (rate limits only)
    public const string ModeChanging = "guard.mode";             // the guard mode changed (audit trail only; no rules)
    public const string AccessChanging = "guard.access";         // access given, revoked; emergency stop (audit trail only)
}

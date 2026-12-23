using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

public record GuardEndpoint(GuardEndpointKind Kind, string Operation)
{
    /// <summary>Changes to users, roles, keys and apps: rate limited per user at level 2 and above.</summary>
    public bool IsSecurityApi => ChangesUsers || ChangesCredentials;

    public bool ChangesUsers => Operation is GuardOperations.UserChanging or GuardOperations.UserPassword;

    /// <summary>Roles, API keys and OAuth applications: what gives access besides the users themselves.</summary>
    private bool ChangesCredentials => Operation is GuardOperations.RoleChanging or GuardOperations.ApiKeySaving or GuardOperations.OAuthAppSaving;
}

using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>An OAuth application as the guard sees it.</summary>
public class GuardOAuthAppInfo
{
    public string ClientId { get; set; }
    public IList<string> GrantTypes { get; set; } = [];
    public IList<string> RedirectUris { get; set; } = [];
    public bool RequirePkce { get; set; }
}

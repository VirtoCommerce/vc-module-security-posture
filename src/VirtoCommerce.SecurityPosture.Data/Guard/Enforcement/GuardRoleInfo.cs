using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>A role as the guard sees it: its name and permission names.</summary>
public class GuardRoleInfo
{
    public string Id { get; set; }
    public string Name { get; set; }
    public IList<string> Permissions { get; set; } = [];
    public bool Privileged => GuardPrivileges.IsPrivilegedRole(Permissions);
}

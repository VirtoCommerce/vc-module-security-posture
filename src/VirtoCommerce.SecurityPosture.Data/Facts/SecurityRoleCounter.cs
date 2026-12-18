using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>
/// Who can run the posture and who can approve its changes, through roles: officers hold security-posture:manage,
/// approvers security-posture:approve. A fix or a guard request needs an approver other than the requester.
/// </summary>
public static class SecurityRoleCounter
{
    private const int UserPageSize = 500;
    private const int MaxUsersScanned = 20_000;
    private const int MaxRolesScanned = 1_000;

    /// <summary>Administrators hold every permission without a role; the roles are about the people who don't.</summary>
    public static bool IsRoleHolder(ApplicationUser user) =>
        !user.IsAdministrator && (user.LockoutEnd is null || user.LockoutEnd < DateTimeOffset.UtcNow) && user.Roles?.Count > 0;

    public static async Task<IList<(string UserId, IList<string> RoleIds)>> CollectHoldersAsync(IUserSearchService userSearch)
    {
        var holders = new List<(string UserId, IList<string> RoleIds)>();
        for (var skip = 0; skip < MaxUsersScanned; skip += UserPageSize)
        {
            var page = await userSearch.SearchUsersAsync(new UserSearchCriteria { Skip = skip, Take = UserPageSize });
            holders.AddRange(page.Results.Where(IsRoleHolder).Select(u => (u.Id, (IList<string>)u.Roles.Select(r => r.Id).ToList())));
            if (page.Results.Count < UserPageSize)
            {
                break;
            }
        }
        return holders;
    }

    public static async Task<SecurityRoleCounts> CountAsync(RoleManager<Role> roleManager, IList<(string UserId, IList<string> RoleIds)> holders, int maxRoles = MaxRolesScanned)
    {
        var permissionsByRole = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var roleIds = roleManager.SupportsQueryableRoles ? roleManager.Roles.Select(r => r.Id).Take(maxRoles).ToList() : [];
        foreach (var id in roleIds.Union(holders.SelectMany(h => h.RoleIds)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // FindByIdAsync loads the role's permissions; a search doesn't
            var role = await roleManager.FindByIdAsync(id);
            permissionsByRole[id] = new HashSet<string>((role?.Permissions ?? []).Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
        }

        const string manage = ModuleConstants.Security.Permissions.Manage;
        const string approve = ModuleConstants.Security.Permissions.Approve;
        bool Grants(IList<string> roles, string permission) => roles.Any(r => permissionsByRole.TryGetValue(r, out var p) && p.Contains(permission));
        var officers = holders.Where(h => Grants(h.RoleIds, manage)).Select(h => h.UserId).ToHashSet();
        var approvers = holders.Where(h => Grants(h.RoleIds, approve)).Select(h => h.UserId).ToHashSet();

        return new SecurityRoleCounts
        {
            Officers = officers.Count,
            Approvers = approvers.Count,
            // someone other than the officer can approve: with one officer who is also the only approver, nothing can be
            SeparateApprover = officers.Count > 0 && approvers.Any(a => officers.Any(o => o != a)),
            RolesWithManageAndApprove = permissionsByRole.Values.Count(p => p.Contains(manage) && p.Contains(approve)),
        };
    }
}

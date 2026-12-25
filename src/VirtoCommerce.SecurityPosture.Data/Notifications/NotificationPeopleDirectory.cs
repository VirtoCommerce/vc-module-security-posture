using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.Platform.Security.Caching;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>
/// The back-office users that could receive the emails: the holders of the roles with security-posture:manage or
/// security-posture:approve, and the administrators. Kept in the platform cache until a user or a role changes:
/// <see cref="NotificationPeopleCacheRegion"/> on user events, the platform's SecurityCacheRegion on role changes.
/// </summary>
public class NotificationPeopleDirectory(IServiceScopeFactory scopeFactory, IPlatformMemoryCache platformMemoryCache) : INotificationPeopleDirectory
{
    private const string CacheKey = "SecurityPosture:NotificationPeople";
    private const int PageSize = 500;
    private const int MaxUsers = 5_000;
    private const int MaxRoles = 1_000;
    public Task<IList<NotificationPerson>> GetPeopleAsync() =>
        platformMemoryCache.GetOrCreateExclusiveAsync(CacheKey, async options =>
        {
            options.AddExpirationToken(NotificationPeopleCacheRegion.CreateChangeToken());
            options.AddExpirationToken(SecurityCacheRegion.CreateChangeToken());
            return await ReadAsync();
        });

    private async Task<IList<NotificationPerson>> ReadAsync()
    {
        using var scope = scopeFactory.CreateScope();
        var roles = await ReadRolesAsync(scope.ServiceProvider.GetRequiredService<RoleManager<Role>>());
        var userSearch = scope.ServiceProvider.GetRequiredService<IUserSearchService>();

        var users = new Dictionary<string, ApplicationUser>(StringComparer.OrdinalIgnoreCase);
        if (roles.Names.Count > 0)
        {
            await CollectAsync(userSearch, new UserSearchCriteria { Roles = roles.Names.ToArray() }, users);
        }
        // administrators hold every permission without a role; they receive the emails while nobody holds the roles
        await CollectAsync(userSearch, new UserSearchCriteria { UserType = "Administrator" }, users);

        var now = DateTimeOffset.UtcNow;
        return users.Values
            .Select(u => ToPerson(u, roles, now))
            .Where(p => p.IsAdministrator || p.IsOfficer || p.IsApprover)
            .ToList();
    }

    private static NotificationPerson ToPerson(ApplicationUser user, SecurityRoles roles, DateTimeOffset now) => new()
    {
        UserName = user.UserName,
        Email = user.Email,
        IsAdministrator = user.IsAdministrator,
        IsLocked = user.LockoutEnd > now,
        IsOfficer = user.Roles?.Any(r => roles.Officers.Contains(r.Id)) == true,
        IsApprover = user.Roles?.Any(r => roles.Approvers.Contains(r.Id)) == true,
    };

    /// <summary>The roles that hold security-posture:manage (officers) or security-posture:approve (approvers).</summary>
    private static async Task<SecurityRoles> ReadRolesAsync(RoleManager<Role> roleManager)
    {
        var result = new SecurityRoles();
        var roleIds = roleManager.SupportsQueryableRoles ? roleManager.Roles.Select(r => r.Id).Take(MaxRoles).ToList() : [];
        foreach (var id in roleIds)
        {
            // FindByIdAsync loads the role's permissions; a search doesn't
            var role = await roleManager.FindByIdAsync(id);
            if (role is null)
            {
                continue;
            }
            var permissions = (role.Permissions ?? []).Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var officer = permissions.Contains(ModuleConstants.Security.Permissions.Manage);
            var approver = permissions.Contains(ModuleConstants.Security.Permissions.Approve);
            if (officer)
            {
                result.Officers.Add(id);
            }
            if (approver)
            {
                result.Approvers.Add(id);
            }
            if (officer || approver)
            {
                result.Names.Add(role.Name);
            }
        }
        return result;
    }

    private sealed class SecurityRoles
    {
        public HashSet<string> Officers { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Approvers { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Names { get; } = [];
    }

    private static async Task CollectAsync(IUserSearchService userSearch, UserSearchCriteria criteria, Dictionary<string, ApplicationUser> users)
    {
        criteria.Take = PageSize;
        for (var skip = 0; skip < MaxUsers; skip += PageSize)
        {
            criteria.Skip = skip;
            var page = await userSearch.SearchUsersAsync(criteria);
            foreach (var user in page.Results.Where(u => !string.IsNullOrEmpty(u.UserName)))
            {
                users[user.UserName] = user;
            }
            if (page.Results.Count < PageSize)
            {
                break;
            }
        }
    }
}

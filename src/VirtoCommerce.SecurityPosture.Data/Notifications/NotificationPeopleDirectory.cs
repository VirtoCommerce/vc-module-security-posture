using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>
/// The back-office users that could receive the emails: the holders of the roles with security-posture:manage or
/// security-posture:approve, and the administrators. Read again at most every two minutes.
/// </summary>
public class NotificationPeopleDirectory(IServiceScopeFactory scopeFactory) : INotificationPeopleDirectory
{
    private const int PageSize = 500;
    private const int MaxUsers = 5_000;
    private const int MaxRoles = 1_000;
    private static readonly TimeSpan _cacheFor = TimeSpan.FromMinutes(2);
    private static readonly object _lock = new();
    private static (DateTime ReadDate, IList<NotificationPerson> People) _cache;

    public async Task<IList<NotificationPerson>> GetPeopleAsync()
    {
        lock (_lock)
        {
            if (_cache.People is not null && DateTime.UtcNow - _cache.ReadDate < _cacheFor)
            {
                return _cache.People;
            }
        }

        var people = await ReadAsync();
        lock (_lock)
        {
            _cache = (DateTime.UtcNow, people);
        }
        return people;
    }

    /// <summary>Forget the cached people, so the next email reads them again.</summary>
    public static void Reset()
    {
        lock (_lock)
        {
            _cache = default;
        }
    }

    private async Task<IList<NotificationPerson>> ReadAsync()
    {
        using var scope = scopeFactory.CreateScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<Role>>();
        var userSearch = scope.ServiceProvider.GetRequiredService<IUserSearchService>();

        var officerRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var approverRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var roleNames = new List<string>();
        var roleIds = roleManager.SupportsQueryableRoles ? roleManager.Roles.Select(r => r.Id).Take(MaxRoles).ToList() : [];
        foreach (var id in roleIds)
        {
            // FindByIdAsync loads the role's permissions; a search doesn't
            var role = await roleManager.FindByIdAsync(id);
            var permissions = (role?.Permissions ?? []).Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var officer = permissions.Contains(ModuleConstants.Security.Permissions.Manage);
            var approver = permissions.Contains(ModuleConstants.Security.Permissions.Approve);
            if (officer)
            {
                officerRoles.Add(id);
            }
            if (approver)
            {
                approverRoles.Add(id);
            }
            if (officer || approver)
            {
                roleNames.Add(role.Name);
            }
        }

        var users = new Dictionary<string, ApplicationUser>(StringComparer.OrdinalIgnoreCase);
        if (roleNames.Count > 0)
        {
            await CollectAsync(userSearch, new UserSearchCriteria { Roles = roleNames.ToArray() }, users);
        }
        // administrators hold every permission without a role; they receive the emails while nobody holds the roles
        await CollectAsync(userSearch, new UserSearchCriteria { UserType = "Administrator" }, users);

        var now = DateTimeOffset.UtcNow;
        return users.Values
            .Select(u => new NotificationPerson
            {
                UserName = u.UserName,
                Email = u.Email,
                IsAdministrator = u.IsAdministrator,
                IsLocked = u.LockoutEnd is not null && u.LockoutEnd > now,
                IsOfficer = u.Roles?.Any(r => officerRoles.Contains(r.Id)) == true,
                IsApprover = u.Roles?.Any(r => approverRoles.Contains(r.Id)) == true,
            })
            .Where(p => p.IsAdministrator || p.IsOfficer || p.IsApprover)
            .ToList();
    }

    private static async Task CollectAsync(IUserSearchService userSearch, UserSearchCriteria criteria, IDictionary<string, ApplicationUser> users)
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

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Password, lockout, seeded admin, administrators, inactive accounts, who holds the Security Posture roles.</summary>
public class IdentityFactProvider(IServiceProvider services) : IFactProvider
{
    private const int UserPageSize = 500;
    private const int MaxUsersScanned = 20_000;
    private const int InactiveDays = 90;
    private const int MaxRolesScanned = 1_000;

    public string Area => "identity";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var identity = services.GetRequiredService<IOptions<IdentityOptions>>().Value;
        var passwordExtended = OptionsOrDefault<PasswordOptionsExtended>();
        var userExtended = OptionsOrDefault<UserOptionsExtended>();
        var inactivityLockout = InactivityLockoutFacts.Evaluate(await GetRegisteredSettingValuesAsync(InactivityLockoutFacts.SettingNames));
        var passwordLogin = OptionsOrDefault<PasswordLoginOptions>();

        using var scope = services.CreateScope();
        var userSearch = scope.ServiceProvider.GetRequiredService<IUserSearchService>();

        var counts = new UserCounts(DateTime.UtcNow);
        var roleHolders = new List<(string UserId, IList<string> RoleIds)>();
        for (var skip = 0; skip < MaxUsersScanned; skip += UserPageSize)
        {
            var page = await userSearch.SearchUsersAsync(new UserSearchCriteria { Skip = skip, Take = UserPageSize });
            foreach (var user in page.Results)
            {
                counts.Add(user);
                // administrators hold every permission without a role; the roles are about the people who don't
                if (SecurityRoleCounter.IsRoleHolder(user))
                {
                    roleHolders.Add((user.Id, user.Roles.Select(r => r.Id).ToList()));
                }
            }
            if (page.Results.Count < UserPageSize)
            {
                break;
            }
        }

        var facts = BuildFacts(identity, passwordExtended, userExtended, inactivityLockout, passwordLogin, counts);
        facts["securityRoles"] = await SecurityRolesAsync(scope.ServiceProvider.GetRequiredService<RoleManager<Role>>(), roleHolders);
        return facts;
    }

    private static async Task<Dictionary<string, object>> SecurityRolesAsync(RoleManager<Role> roleManager, IList<(string UserId, IList<string> RoleIds)> holders)
    {
        var counts = await SecurityRoleCounter.CountAsync(roleManager, holders, MaxRolesScanned);
        return new Dictionary<string, object>
        {
            ["officers"] = (long)counts.Officers,
            ["approvers"] = (long)counts.Approvers,
            ["separateApprover"] = counts.SeparateApprover,
            ["rolesWithManageAndApprove"] = (long)counts.RolesWithManageAndApprove,
        };
    }

    private T OptionsOrDefault<T>() where T : class, new() => services.GetService<IOptions<T>>()?.Value ?? new T();

    private async Task<IReadOnlyDictionary<string, object>> GetRegisteredSettingValuesAsync(IEnumerable<string> names)
    {
        var settingsManager = services.GetRequiredService<ISettingsManager>();
        var registered = settingsManager.AllRegisteredSettings.Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

        foreach (var name in names.Where(registered.Contains))
        {
            var setting = await settingsManager.GetObjectSettingAsync(name);
            values[name] = setting.Value ?? setting.DefaultValue;
        }

        return values;
    }

    private static Dictionary<string, object> BuildFacts(IdentityOptions identity, PasswordOptionsExtended passwordExtended, UserOptionsExtended userExtended,
        InactivityLockout inactivityLockout, PasswordLoginOptions passwordLogin, UserCounts counts)
    {
        return new Dictionary<string, object>
        {
            ["passwordLoginEnabled"] = passwordLogin.Enabled,
            ["password"] = new Dictionary<string, object>
            {
                ["requiredLength"] = (long)identity.Password.RequiredLength,
                ["requireDigit"] = identity.Password.RequireDigit,
                ["requireNonAlphanumeric"] = identity.Password.RequireNonAlphanumeric,
                ["history"] = (long)(passwordExtended.PasswordHistory ?? 0),
                ["maxAgeDays"] = (long)(userExtended.MaxPasswordAge?.TotalDays ?? 0),
            },
            ["lockout"] = new Dictionary<string, object>
            {
                ["maxFailedAttempts"] = (long)identity.Lockout.MaxFailedAccessAttempts,
                ["durationMinutes"] = (long)identity.Lockout.DefaultLockoutTimeSpan.TotalMinutes,
                ["autoLockInactive"] = inactivityLockout.Enabled,
                ["inactiveDays"] = (long)inactivityLockout.InactiveDays,
            },
            ["seededAdmin"] = new Dictionary<string, object> { ["exists"] = counts.SeededExists, ["passwordChanged"] = counts.SeededChanged },
            ["administratorCount"] = (long)counts.Administrators,
            ["backofficeUsers"] = (long)counts.Managers,
            ["backofficeLockoutDisabled"] = (long)counts.LockoutDisabled,
            ["inactiveBackofficeUsers90"] = (long)counts.Inactive90,
            ["users"] = (long)counts.Total,
        };
    }

    private sealed class UserCounts(DateTime now)
    {
        public int Administrators { get; private set; }
        public int Total { get; private set; }
        public int Inactive90 { get; private set; }
        public int Managers { get; private set; }
        public int LockoutDisabled { get; private set; }
        public bool SeededExists { get; private set; }
        public bool SeededChanged { get; private set; }

        public void Add(ApplicationUser user)
        {
            Total++;
            if (user.IsAdministrator)
            {
                Administrators++;
            }
            var isBackoffice = user.IsAdministrator || user.UserType is "Administrator" or "Manager";
            if (isBackoffice)
            {
                AddBackoffice(user);
            }
            if (string.Equals(user.UserName, "admin", StringComparison.OrdinalIgnoreCase))
            {
                SeededExists = user.LockoutEnd is null || user.LockoutEnd < DateTimeOffset.UtcNow;
                SeededChanged = user.LastPasswordChangedDate.HasValue && !user.PasswordExpired;
            }
        }

        private void AddBackoffice(ApplicationUser user)
        {
            Managers++;
            if (!user.LockoutEnabled)
            {
                LockoutDisabled++;
            }
            if (user.LastLoginDate.HasValue && (now - user.LastLoginDate.Value).TotalDays > InactiveDays)
            {
                Inactive90++;
            }
        }
    }
}

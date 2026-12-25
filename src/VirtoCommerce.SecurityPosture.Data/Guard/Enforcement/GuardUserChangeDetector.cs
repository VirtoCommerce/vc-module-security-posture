using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>
/// Records user changes that didn't go through the guarded platform endpoints (other modules writing users, xAPI,
/// jobs), after the fact: they can't be stopped any more, only recorded. Requests the guard filter already checked
/// are skipped, and so are storefront customer accounts and sign-ins (every sign-in updates the user).
/// </summary>
public class GuardUserChangeDetector(IServiceScopeFactory scopeFactory, IHttpContextAccessor httpContextAccessor, ILogger<GuardUserChangeDetector> logger)
    : IEventHandler<UserChangingEvent>
{
    public const string SystemActor = "system";

    public async Task Handle(UserChangingEvent message)
    {
        var httpContext = httpContextAccessor?.HttpContext;
        if (GuardRequestInfo.IsChecked(httpContext) || message?.ChangedEntries is null)
        {
            return;
        }

        foreach (var entry in message.ChangedEntries.Where(IsSecurityRelevant))
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                var loader = scope.ServiceProvider.GetRequiredService<IGuardStateLoader>();
                var context = await BuildContextAsync(loader, entry, httpContext);
                if (context is not null)
                {
                    await scope.ServiceProvider.GetRequiredService<IGuardService>().EvaluateAsync(context);
                }
            }
            catch (Exception ex)
            {
                // record only: a failure here must never break the user change itself
                logger.LogWarning(ex, "Security Guard: recording a user change after the fact failed");
            }
        }
    }

    /// <summary>The context of a user change, or null when the guard has nothing to say about it (customer accounts).</summary>
    public static async Task<GuardContext> BuildContextAsync(IGuardStateLoader loader, GenericChangedEntry<ApplicationUser> entry, HttpContext httpContext)
    {
        var state = StateOf(entry.EntryState);
        var user = entry.NewEntry ?? entry.OldEntry;
        var (oldRoles, newRoles) = await ResolveRolesAsync(loader, entry);

        var oldMap = entry.EntryState == EntryState.Added ? GuardUserStates.Empty() : GuardUserStates.ToMap(entry.OldEntry, oldRoles, state);
        var newMap = GuardUserStates.ToMap(user, newRoles, state);
        GuardUserStates.AddRoleDiff(newMap, oldRoles, newRoles);

        if (IsCustomerNoise(entry.EntryState, oldMap, newMap))
        {
            return null;
        }

        return ToContext(httpContext, user, oldMap, newMap);
    }

    private static async Task<(IList<GuardRoleInfo> Old, IList<GuardRoleInfo> New)> ResolveRolesAsync(IGuardStateLoader loader, GenericChangedEntry<ApplicationUser> entry)
    {
        // no roles posted: the platform keeps the stored ones
        var newRoles = await GuardUserStates.ResolveRolesAsync(loader, entry.NewEntry?.Roles ?? entry.OldEntry?.Roles);
        var oldRoles = entry.EntryState == EntryState.Added
            ? []
            : await GuardUserStates.ResolveRolesAsync(loader, entry.OldEntry?.Roles);
        return (oldRoles, newRoles);
    }

    private static GuardContext ToContext(HttpContext httpContext, ApplicationUser user, IDictionary<string, object> oldMap, IDictionary<string, object> newMap) =>
        new()
        {
            Operation = GuardOperations.UserChanging,
            Actor = GuardRequestInfo.GetActor(httpContext?.User) ?? SystemActor,
            Client = GuardRequestInfo.GetClient(httpContext?.User),
            IpAddress = GuardRequestInfo.GetIpAddress(httpContext),
            TargetKey = user.UserName,
            TargetName = user.UserName,
            Old = oldMap,
            New = newMap,
            Summary = GuardUserStates.Describe(newMap, oldMap, user.UserName),
            AfterTheFact = true,
        };

    /// <summary>Storefront customers: a new or deleted customer account, or one that stays a plain customer.</summary>
    public static bool IsCustomerNoise(EntryState state, IDictionary<string, object> oldMap, IDictionary<string, object> newMap) => state switch
    {
        EntryState.Added => GuardUserStates.IsPlainCustomer(newMap),
        EntryState.Deleted => GuardUserStates.IsPlainCustomer(oldMap),
        _ => GuardUserStates.IsPlainCustomer(oldMap) && GuardUserStates.IsPlainCustomer(newMap),
    };

    /// <summary>Created and deleted users, and changes of the fields the guard rules look at (not the sign-in date).</summary>
    public static bool IsSecurityRelevant(GenericChangedEntry<ApplicationUser> entry)
    {
        if (entry is null || (entry.NewEntry ?? entry.OldEntry) is null)
        {
            return false;
        }
        if (entry.EntryState is EntryState.Added or EntryState.Deleted || entry.OldEntry is null || entry.NewEntry is null)
        {
            return true;
        }
        return FieldsChanged(entry.OldEntry, entry.NewEntry);
    }

    private static bool FieldsChanged(ApplicationUser o, ApplicationUser n)
    {
        var flags = o.IsAdministrator != n.IsAdministrator || o.TwoFactorEnabled != n.TwoFactorEnabled || o.LockoutEnabled != n.LockoutEnabled;
        return flags || !string.Equals(o.UserType, n.UserType, StringComparison.OrdinalIgnoreCase) || RolesChanged(o, n);
    }

    private static bool RolesChanged(ApplicationUser o, ApplicationUser n)
    {
        // no roles posted: the platform leaves the roles as they are
        if (n.Roles is null)
        {
            return false;
        }
        static string Key(Role r) => r.Name ?? r.Id;
        var before = new HashSet<string>((o.Roles ?? []).Select(Key), StringComparer.OrdinalIgnoreCase);
        return !before.SetEquals(n.Roles.Select(Key));
    }

    private static string StateOf(EntryState state) => state switch
    {
        EntryState.Added => GuardUserStates.Added,
        EntryState.Deleted => GuardUserStates.Deleted,
        _ => GuardUserStates.Modified,
    };
}

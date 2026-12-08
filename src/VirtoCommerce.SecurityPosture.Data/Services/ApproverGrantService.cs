using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>
/// Temporary approvers, a preview feature. The module reads the grant on each approval, so a grant works at once and ends at once,
/// with no token refresh (unlike a role change). While preview features are off no grant counts and none can be given.
/// </summary>
public class ApproverGrantService(
    SecurityPostureDbContext db,
    ISettingsManager settingsManager,
    IServiceScopeFactory scopeFactory,
    ISecurityPostureClock clock) : IApproverGrantService
{
    private const int MaxReasonLength = 1024;

    private Task<bool> PreviewOnAsync() => settingsManager.GetValueAsync<bool>(ModuleConstants.Settings.General.PreviewFeatures);

    public async Task<IList<ApproverGrant>> GetActiveAsync()
    {
        if (!await PreviewOnAsync())
        {
            return [];
        }
        var now = clock.UtcNow;
        var rows = await db.ApproverGrants.AsNoTracking()
            .Where(x => x.RevokedDate == null && x.ValidUntil > now)
            .OrderBy(x => x.ValidUntil)
            .ToListAsync();
        return rows.Select(x => x.ToModel()).ToList();
    }

    public async Task<ApproverGrant> GetActiveForUserAsync(string userId)
    {
        if (string.IsNullOrEmpty(userId) || !await PreviewOnAsync())
        {
            return null;
        }
        var now = clock.UtcNow;
        var row = await db.ApproverGrants.AsNoTracking()
            .Where(x => x.UserId == userId && x.RevokedDate == null && x.ValidUntil > now)
            .OrderByDescending(x => x.ValidUntil)
            .FirstOrDefaultAsync();
        return row?.ToModel();
    }

    public async Task<ApproverGrant> GrantAsync(ApproverGrantRequest request, string grantedById, string grantedBy)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!await PreviewOnAsync())
        {
            throw new InvalidOperationException("Temporary approvers are a preview feature; turn on Security Posture preview features first.");
        }
        if (string.IsNullOrWhiteSpace(request.UserId))
        {
            throw new InvalidOperationException("Choose the person.");
        }
        if (request.UserId == grantedById)
        {
            throw new InvalidOperationException("You can't make yourself an approver; another person needs to approve your changes.");
        }
        if (request.Days < 1 || request.Days > ApproverGrant.MaxDays)
        {
            throw new InvalidOperationException($"A temporary approver lasts 1 to {ApproverGrant.MaxDays} days.");
        }
        var reason = request.Reason?.Trim();
        if (string.IsNullOrEmpty(reason))
        {
            throw new InvalidOperationException("Say why, so the team knows later.");
        }

        var user = await FindUserAsync(request.UserId)
            ?? throw new InvalidOperationException("The person isn't found.");
        if (user.LockoutEnd is { } lockedUntil && lockedUntil > DateTimeOffset.UtcNow)
        {
            throw new InvalidOperationException($"{user.UserName} is locked out.");
        }
        if (user.UserType is not ("Administrator" or "Manager") && !user.IsAdministrator)
        {
            throw new InvalidOperationException("Only a backoffice user can approve.");
        }

        var now = clock.UtcNow;
        // one grant per person: a new one replaces the one in force
        var current = await db.ApproverGrants.Where(x => x.UserId == user.Id && x.RevokedDate == null && x.ValidUntil > now).ToListAsync();
        foreach (var old in current)
        {
            old.RevokedDate = now;
            old.RevokedBy = grantedBy;
            old.ModifiedBy = grantedBy;
            old.ModifiedDate = now;
        }

        var entity = new ApproverGrantEntity
        {
            Id = Guid.NewGuid().ToString("N"),
            UserId = user.Id,
            UserName = user.UserName,
            ValidUntil = now.AddDays(request.Days),
            Reason = reason.Length > MaxReasonLength ? reason[..MaxReasonLength] : reason,
            GrantedBy = grantedBy,
            CreatedBy = grantedBy,
            CreatedDate = now,
            ModifiedBy = grantedBy,
            ModifiedDate = now,
        };
        db.ApproverGrants.Add(entity);
        await db.SaveChangesAsync();
        return entity.ToModel();
    }

    public async Task<ApproverGrant> RevokeAsync(string id, string revokedBy)
    {
        var entity = await db.ApproverGrants.FirstOrDefaultAsync(x => x.Id == id)
            ?? throw new InvalidOperationException("The grant isn't found.");
        var now = clock.UtcNow;
        if (entity.RevokedDate is null && entity.ValidUntil > now)
        {
            entity.RevokedDate = now;
            entity.RevokedBy = revokedBy;
            entity.ModifiedBy = revokedBy;
            entity.ModifiedDate = now;
            await db.SaveChangesAsync();
        }
        return entity.ToModel();
    }

    private async Task<ApplicationUser> FindUserAsync(string userId)
    {
        using var scope = scopeFactory.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        return await userManager.FindByIdAsync(userId);
    }
}

/// <summary>Role counts for the home's second-person stage; the same numbers the VC-IAM-010 and VC-IAM-011 rules check.</summary>
public class SetupStatusService(IServiceScopeFactory scopeFactory) : ISetupStatusService
{
    public async Task<SecurityRoleCounts> GetRoleCountsAsync()
    {
        using var scope = scopeFactory.CreateScope();
        var holders = await SecurityRoleCounter.CollectHoldersAsync(scope.ServiceProvider.GetRequiredService<Platform.Core.Security.Search.IUserSearchService>());
        return await SecurityRoleCounter.CountAsync(scope.ServiceProvider.GetRequiredService<RoleManager<Role>>(), holders);
    }
}

/// <summary>What a temporary approver may decide. Everything else still needs security-posture:approve.</summary>
public static class ApproverGrantScope
{
    /// <summary>Operations that hand over another account (sign in as it, set its password): never for a temporary approver.</summary>
    private static readonly HashSet<string> _accountTakeover = new(StringComparer.OrdinalIgnoreCase)
    {
        GuardOperations.UserPassword, GuardOperations.Impersonation,
    };

    /// <summary>Never what the person who granted the rights asked for: the grant isn't a way to approve one's own request.</summary>
    public static bool NotFromGrantor(ApproverGrant grant, string requestedBy) =>
        !string.Equals(grant.GrantedBy, requestedBy, StringComparison.OrdinalIgnoreCase);

    public static bool CoversChange(ApproverGrant grant, ChangeRequest change) =>
        grant is not null && change is not null && NotFromGrantor(grant, change.RequestedBy);

    /// <summary>A risk acceptance of at most 30 days from now.</summary>
    public static bool CoversRisk(ApproverGrant grant, RiskAcceptance risk, DateTime now) =>
        grant is not null && risk is not null && NotFromGrantor(grant, risk.RequestedBy) && risk.ExpiresDate <= now.AddDays(ApproverGrant.MaxRiskDays);

    /// <summary>A blocked operation whose rule is medium or low, that hands over no account. Never a level or custom-rules change.</summary>
    public static bool CoversGuard(ApproverGrant grant, GuardRequest request, GuardRule rule) =>
        grant is not null && request is not null && rule is not null
        && request.Kind == GuardRequestKinds.Operation
        && NotFromGrantor(grant, request.RequestedBy)
        && !_accountTakeover.Contains(request.Operation ?? string.Empty)
        && rule.Severity?.ToLowerInvariant() is "medium" or "low";
}

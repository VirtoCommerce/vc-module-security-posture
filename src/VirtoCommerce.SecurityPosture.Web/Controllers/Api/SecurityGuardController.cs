using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;
using PlatformAuthorizationOptions = VirtoCommerce.Platform.Core.Security.AuthorizationOptions;

namespace VirtoCommerce.SecurityPosture.Web.Controllers.Api;

/// <summary>Security Guard: mode, operators and their access, audit trail, approvals and the guard rules.</summary>
[Authorize]
[Route("api/security-posture/guard")]
public class SecurityGuardController(IGuardService guardService, UserManager<ApplicationUser> userManager,
    IAuthorizationService authorizationService, ISetupStatusService setupStatus, IUserSessionsService userSessions,
    IOptions<PlatformAuthorizationOptions> authorizationOptions) : Controller
{
    private const string CustomerUserType = "Customer";
    private const int MaxSearchTake = 200;

    // the person really acting: during impersonation the operator, so no one approves their own request by signing in as another
    private string UserName => GuardRequestInfo.GetActor(User) ?? "unknown";

    private BadRequestObjectResult Problem(InvalidOperationException ex) => BadRequest(new { message = ex.Message });

    /// <summary>The people Protect would block are checked for being Backoffice users, at most this many.</summary>
    private const int MaxOperatorLookups = 50;

    private async Task<bool> IsBackofficeUserAsync(string name)
    {
        var user = string.IsNullOrWhiteSpace(name) ? null : await userManager.FindByNameAsync(name.Trim());
        return user is not null && !string.Equals(user.UserType, CustomerUserType, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> HasAsync(string permission) => (await authorizationService.AuthorizeAsync(User, permission)).Succeeded;

    [HttpGet("status")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardStatus>> GetStatus()
    {
        var status = await guardService.GetStatusAsync();
        var mine = await guardService.SearchRequestsAsync(new GuardRequestSearchCriteria
        {
            States = [GuardRequestState.Pending], RequestedBy = UserName, Take = 0,
        });
        status.PendingMine = mine.TotalCount;
        foreach (var person in (status.WouldStopBy ?? []).Take(MaxOperatorLookups))
        {
            person.CanBeOperator = await IsBackofficeUserAsync(person.Actor);
        }
        return Ok(status);
    }

    /// <summary>Raises the mode at once; leaving Protect asks another person to approve.</summary>
    [HttpPut("mode")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardStatus>> SetMode([FromBody] GuardModeRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the mode." });
        }
        if (request.Mode == GuardMode.Protect && (await guardService.GetStatusAsync()).Mode != GuardMode.Protect && !await HasSecondPersonAsync())
        {
            return BadRequest(new { message = NoSecondPerson });
        }
        try
        {
            var status = await guardService.SetModeAsync(request, UserName);
            // leaving Protect waits for another person: 202 with the request to follow, the mode itself is unchanged
            return status.Mode != request.Mode && status.PendingModeRequest is { } waiting
                ? Accepted($"/api/security-posture/guard/requests/{waiting.Id}", status)
                : Ok(status);
        }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    /// <summary>
    /// Makes Backoffice users temporary operators. A security officer (manage or approve) does it for other people at once
    /// and may open emergency access for themself for an hour; anyone else asks for themself and another person approves.
    /// </summary>
    [HttpPost("access")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequest>> GiveAccess([FromBody] GuardAccessRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the access." });
        }
        foreach (var name in (request.Users ?? []).Where(n => !string.IsNullOrWhiteSpace(n)))
        {
            if (!await IsBackofficeUserAsync(name))
            {
                return BadRequest(new { message = $"{name.Trim()} is not a Backoffice user." });
            }
        }
        var canGive = await HasAsync(Permissions.Manage) || await HasAsync(Permissions.Approve);
        try { return Ok(await guardService.GiveAccessAsync(request, UserName, canGive)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("access/{id}/revoke")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardRequest>> RevokeAccess(string id, [FromBody] GuardDecisionRequest request)
    {
        try { return Ok(await guardService.RevokeAccessAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    /// <summary>
    /// Revokes every access, rejects every access request and signs out every backoffice user but the caller: a new
    /// security stamp ends browser sessions, and their tokens and authorizations are revoked, so a refresh token no
    /// longer works. An access token already given out works until it expires unless the platform checks tokens
    /// against the database (Authorization:EnablePersistentStorageTokenValidation). Customers are not signed out.
    /// </summary>
    [HttpPost("emergency")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardEmergencyResult>> EmergencyStop([FromBody] GuardDecisionRequest request)
    {
        var result = await guardService.EmergencyStopAsync(UserName, request?.Comment);
        var userNames = await userManager.Users
            .Where(u => u.UserType != CustomerUserType)
            .Select(u => u.UserName)
            .ToListAsync();
        foreach (var userName in userNames.Where(n => !string.IsNullOrEmpty(n) && !string.Equals(n, UserName, StringComparison.OrdinalIgnoreCase)))
        {
            var user = await userManager.FindByNameAsync(userName);
            if (user is not null && (await userManager.UpdateSecurityStampAsync(user)).Succeeded)
            {
                await userSessions.TerminateAllUserSessions(user.Id);
                result.SignedOut++;
            }
        }
        var options = authorizationOptions.Value;
        // Stable 14 has no persistent token validation: issued access tokens stay valid until they expire
        result.AccessTokensEndInMinutes = (int)Math.Ceiling(options.AccessTokenLifeTime.TotalMinutes);
        return Ok(result);
    }

    [HttpPost("events/search")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardEventSearchResult>> SearchEvents([FromBody] GuardEventSearchCriteria criteria)
    {
        if (criteria is null)
        {
            return BadRequest(new { message = "Give the search criteria." });
        }
        criteria.Take = Math.Clamp(criteria.Take, 0, MaxSearchTake);
        return Ok(await guardService.SearchEventsAsync(criteria));
    }

    [HttpGet("events/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardEvent>> GetEvent(string id)
    {
        var guardEvent = await guardService.GetEventAsync(id);
        return guardEvent is null ? NotFound() : Ok(guardEvent);
    }

    [HttpPost("requests/search")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequestSearchResult>> SearchRequests([FromBody] GuardRequestSearchCriteria criteria)
    {
        if (criteria is null)
        {
            return BadRequest(new { message = "Give the search criteria." });
        }
        criteria.Take = Math.Clamp(criteria.Take, 0, MaxSearchTake);
        return Ok(await guardService.SearchRequestsAsync(criteria));
    }

    [HttpGet("requests/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequest>> GetRequest(string id)
    {
        var request = await guardService.GetRequestAsync(id);
        return request is null ? NotFound() : Ok(request);
    }

    /// <summary>Another person than the requester approves: access starts, a mode request applies the mode, operators are added.</summary>
    [HttpPost("requests/{id}/approve")]
    [Authorize(Permissions.Approve)]
    public async Task<ActionResult<GuardRequest>> Approve(string id, [FromBody] GuardDecisionRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the decision." });
        }
        if (await guardService.GetRequestAsync(id) is null)
        {
            return NotFound();
        }
        try { return Ok(await guardService.ApproveAsync(id, UserName, request.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("requests/{id}/reject")]
    [Authorize(Permissions.Approve)]
    public async Task<ActionResult<GuardRequest>> Reject(string id, [FromBody] GuardDecisionRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the decision." });
        }
        if (await guardService.GetRequestAsync(id) is null)
        {
            return NotFound();
        }
        try { return Ok(await guardService.RejectAsync(id, UserName, request.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    public const string NoSecondPerson =
        "Name an approver first: in Protect, access, new operators and leaving Protect need another person's approval, and nobody else can approve now. "
        + "Give a role with security-posture:approve to someone else (Security posture › Set up › Second person).";

    /// <summary>
    /// Someone other than the caller can approve: an approver (a role with security-posture:approve) or another
    /// administrator, active and not locked out.
    /// </summary>
    private async Task<bool> HasSecondPersonAsync()
    {
        var roles = await setupStatus.GetRoleCountsAsync();
        var me = await userManager.FindByNameAsync(UserName);
        var meCounted = me is not null && !me.IsAdministrator && await HasAsync(Permissions.Approve) ? 1 : 0;
        if (roles.Approvers - meCounted > 0)
        {
            return true;
        }
        var now = DateTimeOffset.UtcNow;
        return await userManager.Users.AnyAsync(u => u.IsAdministrator && u.UserName != UserName && (u.LockoutEnd == null || u.LockoutEnd < now));
    }

    /// <summary>The requester takes back a pending request of their own.</summary>
    [HttpPost("requests/{id}/withdraw")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequest>> Withdraw(string id, [FromBody] GuardDecisionRequest request)
    {
        try { return Ok(await guardService.WithdrawAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpGet("rules")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<GuardRule>>> GetRules() => Ok(await guardService.GetRulesAsync());
}

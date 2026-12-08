using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Services;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.Web.Controllers.Api;

/// <summary>Security Guard: level, audit trail, approvals and the guard rules.</summary>
[Authorize]
[Route("api/security-posture/guard")]
public class SecurityGuardController(IGuardService guardService, UserManager<ApplicationUser> userManager,
    IApproverGrantService grantService, IAuthorizationService authorizationService) : Controller
{
    private const string CustomerUserType = "Customer";
    private const int MaxSearchTake = 200;

    private string UserName => User.Identity?.Name ?? "unknown";

    private BadRequestObjectResult Problem(InvalidOperationException ex) => BadRequest(new { message = ex.Message });

    /// <summary>
    /// security-posture:approve, or a temporary approver grant that covers the request: a blocked operation of a medium or low rule
    /// that hands over no account. Null when the user may decide; a 403 otherwise.
    /// </summary>
    private async Task<ActionResult> DenyUnlessApproverAsync(GuardRequest request)
    {
        if ((await authorizationService.AuthorizeAsync(User, Permissions.Approve)).Succeeded)
        {
            return null;
        }
        var grant = await grantService.GetActiveForUserAsync(User.GetUserId());
        if (grant is null)
        {
            return Forbid();
        }
        var rule = (await guardService.GetRulesAsync()).FirstOrDefault(r => string.Equals(r.Id, request.RuleId, StringComparison.OrdinalIgnoreCase));
        return ApproverGrantScope.CoversGuard(grant, request, rule) ? null : Forbid();
    }

    [HttpGet("status")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardStatus>> GetStatus() => Ok(await guardService.GetStatusAsync());

    /// <summary>Raises the level at once, or asks another person to approve a lower level (a break-glass account may leave lockdown alone).</summary>
    [HttpPut("level")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardStatus>> SetLevel([FromBody] GuardLevelRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the level." });
        }
        try { return Ok(await guardService.SetLevelAsync(request, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    /// <summary>Turns custom mode on or off and sets the action per rule; weakening a rule waits for another person.</summary>
    [HttpPut("custom")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardStatus>> SetCustom([FromBody] GuardCustomRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the custom rules." });
        }
        try { return Ok(await guardService.SetCustomAsync(request, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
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

    /// <summary>Another person than the requester approves: an operation request becomes a one-time permit, a level request applies the level.</summary>
    [HttpPost("requests/{id}/approve")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequest>> Approve(string id, [FromBody] GuardDecisionRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the decision." });
        }
        if (await guardService.GetRequestAsync(id) is not { } pending)
        {
            return NotFound();
        }
        if (await DenyUnlessApproverAsync(pending) is { } denied)
        {
            return denied;
        }
        try { return Ok(await guardService.ApproveAsync(id, UserName, request.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("requests/{id}/reject")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<GuardRequest>> Reject(string id, [FromBody] GuardDecisionRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the decision." });
        }
        if (await guardService.GetRequestAsync(id) is not { } pending)
        {
            return NotFound();
        }
        if (await DenyUnlessApproverAsync(pending) is { } denied)
        {
            return denied;
        }
        try { return Ok(await guardService.RejectAsync(id, UserName, request.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpGet("rules")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<GuardRule>>> GetRules() => Ok(await guardService.GetRulesAsync());

    /// <summary>
    /// Signs out every backoffice user except the break-glass accounts by changing their security stamp; for lockdown.
    /// Customers are not signed out.
    /// </summary>
    [HttpPost("sessions/revoke")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<GuardSessionRevokeResult>> RevokeSessions()
    {
        var status = await guardService.GetStatusAsync();
        var breakGlass = new HashSet<string>(status.BreakGlassUsers, StringComparer.OrdinalIgnoreCase);
        var userNames = await userManager.Users
            .Where(u => u.UserType != CustomerUserType)
            .Select(u => u.UserName)
            .ToListAsync();
        var count = 0;
        foreach (var userName in userNames.Where(n => !string.IsNullOrEmpty(n) && !breakGlass.Contains(n)))
        {
            var user = await userManager.FindByNameAsync(userName);
            if (user is null)
            {
                continue;
            }
            var result = await userManager.UpdateSecurityStampAsync(user);
            if (result.Succeeded)
            {
                count++;
            }
        }
        return Ok(new GuardSessionRevokeResult { Count = count });
    }
}

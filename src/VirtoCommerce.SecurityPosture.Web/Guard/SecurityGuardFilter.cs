using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Logging;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Global MVC filter: before a guarded platform endpoint runs, loads the current state, builds the guard context from the
/// action arguments and asks the guard. An operation that waits for approval or is blocked never reaches the action:
/// it is answered with 403 problem+json. In Protect mode the security API is also rate limited per user. Off: nothing is checked.
/// </summary>
public class SecurityGuardFilter(
    IGuardService guard,
    GuardContextBuilder builder,
    IGuardEnforcementSettings settings,
    GuardRateLimiter rateLimiter,
    ILogger<SecurityGuardFilter> logger) : IAsyncActionFilter
{
    public const string ApiKeyPrefix = "api:";

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var endpoint = GuardEndpoints.Match(context.HttpContext.Request.Method, context.ActionDescriptor.AttributeRouteInfo?.Template);
        if (endpoint is null)
        {
            await next();
            return;
        }

        var result = await CheckAsync(context, endpoint);
        if (result is not null)
        {
            context.Result = result;
            return;
        }

        if (endpoint.ChangesUsers)
        {
            // the user change this request makes has been checked: the after-the-fact detector skips it
            GuardRequestInfo.MarkChecked(context.HttpContext);
        }
        await next();
    }

    /// <summary>The answer that stops the request, or null to let it run.</summary>
    internal async Task<IActionResult> CheckAsync(ActionExecutingContext context, GuardEndpoint endpoint)
    {
        var httpContext = context.HttpContext;
        var snapshot = await settings.GetAsync();
        var caller = new GuardCaller(
            GuardRequestInfo.GetActor(httpContext.User),
            GuardRequestInfo.GetClient(httpContext.User),
            GuardRequestInfo.GetIpAddress(httpContext));

        if (endpoint.IsSecurityApi && snapshot.RateLimited
            && !rateLimiter.TryAcquire(ApiKeyPrefix + (caller.Actor ?? caller.IpAddress), snapshot.SecurityApiPerMinute, out var retryAfter))
        {
            GuardResponses.SetRetryAfter(httpContext.Response, retryAfter);
            return GuardResponses.ToResult(GuardResponses.RateLimited(snapshot.Mode));
        }

        GuardBuildResult build;
        try
        {
            build = await builder.BuildAsync(endpoint, context.ActionArguments, caller);
        }
        catch (Exception ex)
        {
            // the current state couldn't be read: let the platform answer, as it would without the guard
            logger.LogWarning(ex, "Security Guard: building the context of {Operation} failed", endpoint.Operation);
            return null;
        }

        // the guard's state (mode, operators) never changes through the settings API, even when the guard is off
        if (!string.IsNullOrEmpty(build.Refusal))
        {
            return GuardResponses.ToResult(GuardResponses.Refusal(build.Refusal, snapshot.Mode));
        }
        if (snapshot.Mode == GuardMode.Off)
        {
            return null;
        }

        foreach (var guardContext in build.Contexts)
        {
            var decision = await guard.EvaluateAsync(guardContext, httpContext.RequestAborted);
            if (!decision.Allowed)
            {
                return GuardResponses.ToResult(GuardResponses.Problem(decision, guardContext));
            }
        }
        return null;
    }
}

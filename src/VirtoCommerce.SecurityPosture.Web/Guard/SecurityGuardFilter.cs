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
/// The guard's check of one guarded platform endpoint: loads the current state, builds the guard context from the action
/// arguments and asks the guard. An operation that waits for approval or is blocked never reaches the action: it is
/// answered with 403 problem+json. In Protect mode the security API is also rate limited per user. Off: nothing is checked.
/// Created per request only for guarded endpoints, by <see cref="SecurityGuardGate"/>.
/// </summary>
public class SecurityGuardFilter(
    IGuardService guard,
    GuardContextBuilder builder,
    IGuardEnforcementSettings settings,
    GuardRateLimiter rateLimiter,
    ILogger<SecurityGuardFilter> logger) : IAsyncActionFilter
{
    public const string ApiKeyPrefix = "api:";

    public Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var endpoint = GuardEndpoints.Match(context.HttpContext.Request.Method, context.ActionDescriptor.AttributeRouteInfo?.Template);
        return endpoint is null ? next() : ExecuteAsync(context, endpoint, next);
    }

    /// <summary>Checks a guarded endpoint, then runs it or answers instead of it.</summary>
    public async Task ExecuteAsync(ActionExecutingContext context, GuardEndpoint endpoint, ActionExecutionDelegate next)
    {
        var (result, wasChecked) = await CheckAsync(context, endpoint);
        if (result is not null)
        {
            context.Result = result;
            return;
        }

        // only a change the guard really evaluated is skipped by the after-the-fact detector: one it couldn't check is
        // recorded there instead of disappearing
        if (endpoint.ChangesUsers && wasChecked)
        {
            GuardRequestInfo.MarkChecked(context.HttpContext);
        }
        await next();
    }

    /// <summary>
    /// The answer that stops the request (null to let it run), and whether the guard evaluated it. When the guard can't
    /// check the change (its state can't be read, the evaluation fails), Protect refuses it with 503: nothing risky runs
    /// unchecked. Observe and Off let it run, unchecked, so the after-the-fact detector records it.
    /// </summary>
    internal async Task<(IActionResult Result, bool Checked)> CheckAsync(ActionExecutingContext context, GuardEndpoint endpoint)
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
            return (GuardResponses.ToResult(GuardResponses.RateLimited(snapshot.Mode)), true);
        }

        try
        {
            return (await EvaluateAsync(context, endpoint, caller, snapshot), true);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Security Guard: checking {Operation} failed", endpoint.Operation);
            return snapshot.Mode == GuardMode.Protect
                ? (GuardResponses.ToResult(GuardResponses.Unavailable(snapshot.Mode)), false)
                : (null, false);
        }
    }

    private async Task<IActionResult> EvaluateAsync(ActionExecutingContext context, GuardEndpoint endpoint, GuardCaller caller, GuardEnforcementSnapshot snapshot)
    {
        var build = await builder.BuildAsync(endpoint, context.ActionArguments, caller);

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
            var decision = await guard.EvaluateAsync(guardContext, context.HttpContext.RequestAborted);
            if (!decision.Allowed)
            {
                return GuardResponses.ToResult(GuardResponses.Problem(decision, guardContext));
            }
        }
        return null;
    }
}

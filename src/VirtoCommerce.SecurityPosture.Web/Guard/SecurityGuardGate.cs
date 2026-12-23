using System.Collections.Concurrent;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// The global MVC filter, a singleton: it runs on every action of every module, so all it does is look up whether the
/// action is a guarded platform endpoint (once per action and HTTP method, then from a cache). Only a guarded endpoint
/// gets the guard's check (<see cref="SecurityGuardFilter"/>), resolved from the request's services.
/// </summary>
public class SecurityGuardGate : IAsyncActionFilter
{
    private readonly ConcurrentDictionary<(ActionDescriptor Action, string Method), GuardEndpoint> _endpoints = new();

    public Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var endpoint = Match(context.ActionDescriptor, context.HttpContext.Request.Method);
        if (endpoint is null)
        {
            return next();
        }
        var check = context.HttpContext.RequestServices.GetRequiredService<SecurityGuardFilter>();
        return check.ExecuteAsync(context, endpoint, next);
    }

    /// <summary>The guarded endpoint of an action and method, or null; computed once per pair.</summary>
    public GuardEndpoint Match(ActionDescriptor action, string method) =>
        _endpoints.GetOrAdd((action, method), static key => GuardEndpoints.Match(key.Method, key.Action.AttributeRouteInfo?.Template));
}

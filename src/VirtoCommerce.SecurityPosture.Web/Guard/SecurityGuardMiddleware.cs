using System;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Sign-in, impersonation and the sign-in rate limit. Runs at the start of the pipeline, before OpenIddict and the
/// platform's controllers. In Protect mode, password sign-ins (<c>/connect/token</c> with grant_type=password, and the
/// login API) are limited per IP address and user name, and per IP address at ten times that. A token sign-in counts
/// when it starts and is given back when it succeeds, so only failures use the budget (a parallel burst can't slip
/// past) and the customers of a storefront behind one proxy address don't share one budget of successful sign-ins.
/// <c>grant_type=impersonate</c> is evaluated as <c>user.impersonating</c>.
/// </summary>
public class SecurityGuardMiddleware(RequestDelegate next, ILogger<SecurityGuardMiddleware> logger)
{
    public const string TokenPath = "/connect/token";
    public const string LoginPath = "/api/platform/security/login";
    public const string SignInKeyPrefix = "signin:";
    /// <summary>The per-IP limit of failed sign-ins over all user names is this many times the per-user limit.</summary>
    public const int PerIpFactor = 10;
    private const string RefundKeysItem = "SecurityPosture.Guard.SignInKeys";
    private const string UserNameField = "username";

    private const string GrantTypeField = "grant_type";
    private const string UserIdField = "user_id";
    private const string ClientIdField = "client_id";
    private const string PasswordGrant = "password";
    private const string ImpersonateGrant = "impersonate";
    private const string Anonymous = "anonymous";

    public async Task InvokeAsync(HttpContext context)
    {
        if (!HttpMethods.IsPost(context.Request.Method))
        {
            await next(context);
            return;
        }

        var handled = false;
        try
        {
            handled = await TryStopAsync(context);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Security Guard: checking {Path} failed", context.Request.Path);
        }

        if (!handled)
        {
            await next(context);
            RecordSignInResult(context);
        }
    }

    /// <summary>After the platform answered a token sign-in: one that succeeded gives its count back.</summary>
    public static void RecordSignInResult(HttpContext context)
    {
        if (context.Items.TryGetValue(RefundKeysItem, out var value) && value is string[] keys && context.Response.StatusCode < StatusCodes.Status400BadRequest)
        {
            var limiter = context.RequestServices.GetRequiredService<GuardRateLimiter>();
            foreach (var key in keys)
            {
                limiter.Refund(key);
            }
        }
    }

    /// <summary>True when the request was answered here and must not go on.</summary>
    public static async Task<bool> TryStopAsync(HttpContext context)
    {
        // routing accepts a trailing slash, so the check does too
        var path = context.Request.Path.Value?.TrimEnd('/');
        if (string.Equals(path, TokenPath, StringComparison.OrdinalIgnoreCase) && context.Request.HasFormContentType)
        {
            return await CheckTokenRequestAsync(context);
        }
        if (string.Equals(path, LoginPath, StringComparison.OrdinalIgnoreCase))
        {
            return await CheckLoginRequestAsync(context);
        }
        return false;
    }

    private static async Task<bool> CheckTokenRequestAsync(HttpContext context)
    {
        context.Request.EnableBuffering();
        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        context.Request.Body.Position = 0;

        var grantType = form[GrantTypeField].ToString();
        if (string.Equals(grantType, PasswordGrant, StringComparison.Ordinal))
        {
            var userName = form[UserNameField].ToString();
            return await CheckSignInAsync(context, () => Task.FromResult(userName), refundSuccess: true);
        }
        if (string.Equals(grantType, ImpersonateGrant, StringComparison.Ordinal))
        {
            return await CheckImpersonationAsync(context, form[UserIdField].ToString(), form[ClientIdField].ToString());
        }
        return false;
    }

    // the login API answers 200 for a wrong password too: every attempt counts there
    private static Task<bool> CheckLoginRequestAsync(HttpContext context) =>
        CheckSignInAsync(context, () => ReadLoginUserNameAsync(context), refundSuccess: false);

    /// <summary>Counts a password sign-in against its address and user name; true when it was answered with 429.</summary>
    /// <param name="context">The sign-in request.</param>
    /// <param name="userName">Read only when the limit applies: the request body isn't touched otherwise.</param>
    /// <param name="refundSuccess">Give the count back when the sign-in succeeds (token sign-ins).</param>
    private static async Task<bool> CheckSignInAsync(HttpContext context, Func<Task<string>> userName, bool refundSuccess)
    {
        var services = context.RequestServices;
        var snapshot = await services.GetRequiredService<IGuardEnforcementSettings>().GetAsync();
        if (!snapshot.RateLimited)
        {
            return false;
        }
        var ipKey = SignInKeyPrefix + (ResolveIpAddress(context) ?? Anonymous);
        var userKey = $"{ipKey}|{NormalizeUserName(await userName())}";
        var limiter = services.GetRequiredService<GuardRateLimiter>();
        var perUser = snapshot.SignInPerMinute;

        // counted now (no burst slips past), given back after the answer when the sign-in succeeded
        if (limiter.TryAcquire(userKey, perUser, out var retryAfter) && limiter.TryAcquire(ipKey, perUser * PerIpFactor, out retryAfter))
        {
            if (refundSuccess)
            {
                context.Items[RefundKeysItem] = new[] { userKey, ipKey };
            }
            return false;
        }
        GuardResponses.SetRetryAfter(context.Response, retryAfter);
        await GuardResponses.WriteProblemAsync(context.Response, GuardResponses.RateLimited(snapshot.Mode));
        return true;
    }

    /// <summary>As ASP.NET Core Identity normalizes user names, so spellings of one account share one key.</summary>
    public static string NormalizeUserName(string userName) =>
        userName?.Trim().Normalize().ToUpperInvariant() ?? string.Empty;

    /// <summary>The user name of a login API request (JSON <c>userName</c>), read without consuming the body.</summary>
    private static async Task<string> ReadLoginUserNameAsync(HttpContext context)
    {
        if (context.Request.ContentType?.Contains("json", StringComparison.OrdinalIgnoreCase) != true)
        {
            return null;
        }
        context.Request.EnableBuffering();
        try
        {
            using var json = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted);
            if (json.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }
            foreach (var property in json.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "userName", StringComparison.OrdinalIgnoreCase) && property.Value.ValueKind == JsonValueKind.String)
                {
                    return property.Value.GetString();
                }
            }
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            context.Request.Body.Position = 0;
        }
    }

    private static async Task<bool> CheckImpersonationAsync(HttpContext context, string userId, string client)
    {
        // no user id: the operator goes back to their own account
        if (string.IsNullOrEmpty(userId))
        {
            return false;
        }
        var services = context.RequestServices;
        var loader = services.GetRequiredService<IGuardStateLoader>();
        var target = await loader.FindUserByIdAsync(userId);
        if (target is null)
        {
            return false;
        }

        // the authentication middleware hasn't run yet: authenticate the operator's token with the default scheme
        var principal = context.User?.Identity?.IsAuthenticated == true ? context.User : (await context.AuthenticateAsync()).Principal;
        var roles = await GuardUserStates.ResolveRolesAsync(loader, target.Roles);
        var impersonation = new GuardContext
        {
            Operation = GuardOperations.Impersonation,
            Actor = GuardRequestInfo.GetActor(principal),
            Client = GuardRequestInfo.GetClient(principal) ?? (string.IsNullOrEmpty(client) ? null : client),
            IpAddress = ResolveIpAddress(context),
            TargetKey = target.UserName,
            TargetName = target.UserName,
            Old = GuardUserStates.ToShortMap(target, roles),
            New = GuardUserStates.ToShortMap(target, roles),
            Summary = $"Sign in on behalf of {target.UserName}",
        };
        var decision = await services.GetRequiredService<IGuardService>().EvaluateAsync(impersonation, context.RequestAborted);
        if (decision.Allowed)
        {
            return false;
        }
        await WriteStopAsync(context, decision, impersonation, openIdError: true);
        return true;
    }

    private static Task WriteStopAsync(HttpContext context, GuardDecision decision, GuardContext guardContext, bool openIdError)
    {
        var problem = GuardResponses.Problem(decision, guardContext);
        return openIdError
            ? GuardResponses.WriteOpenIdErrorAsync(context.Response, problem["message"] as string)
            : GuardResponses.WriteProblemAsync(context.Response, problem);
    }

    /// <summary>
    /// The client's address. This middleware runs before the platform's forwarded-headers middleware, so the
    /// X-Forwarded-For header is applied here the way that middleware is configured (only when it is enabled and the
    /// direct peer is a trusted proxy).
    /// </summary>
    internal static string ResolveIpAddress(HttpContext context)
    {
        var remote = context.Connection.RemoteIpAddress;
        var options = context.RequestServices?.GetService<IOptions<ForwardedHeadersOptions>>()?.Value;
        if (options is null || !options.ForwardedHeaders.HasFlag(ForwardedHeaders.XForwardedFor) || !IsTrustedProxy(remote, options))
        {
            return remote?.ToString();
        }
        var forwarded = context.Request.Headers[options.ForwardedForHeaderName].ToString();
        var last = forwarded.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
        return IPEndPoint.TryParse(last ?? string.Empty, out var endPoint) ? endPoint.Address.ToString() : remote?.ToString();
    }

    private static bool IsTrustedProxy(IPAddress remote, ForwardedHeadersOptions options)
    {
        if (options.KnownProxies.Count == 0 && options.KnownIPNetworks.Count == 0)
        {
            return true;
        }
        if (remote is null)
        {
            return false;
        }
        var address = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote;
        return options.KnownProxies.Any(p => p.Equals(remote) || p.Equals(address))
            || options.KnownIPNetworks.Any(n => n.Contains(address));
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Sign-in, impersonation and the sign-in rate limit. Runs at the start of the pipeline, before OpenIddict and the
/// platform's controllers: password sign-ins (<c>/connect/token</c> with grant_type=password and the login API) are
/// counted per IP at level 2 and above and, in lockdown, asked to the guard (only break-glass accounts get through);
/// <c>grant_type=impersonate</c> is evaluated as <c>user.impersonating</c>.
/// </summary>
public class SecurityGuardMiddleware(RequestDelegate next, ILogger<SecurityGuardMiddleware> logger)
{
    public const string TokenPath = "/connect/token";
    public const string LoginPath = "/api/platform/security/login";
    public const string SignInKeyPrefix = "signin:";

    private const string GrantTypeField = "grant_type";
    private const string UserNameField = "username";
    private const string UserIdField = "user_id";
    private const string ClientIdField = "client_id";
    private const string PasswordGrant = "password";
    private const string ImpersonateGrant = "impersonate";
    private const string LoginUserNameProperty = "userName";
    private const string Anonymous = "anonymous";

    private static readonly JsonDocumentOptions JsonOptions = new() { AllowTrailingCommas = true };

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
        }
    }

    /// <summary>True when the request was answered here and must not go on.</summary>
    public static async Task<bool> TryStopAsync(HttpContext context)
    {
        var path = context.Request.Path;
        if (path.Equals(TokenPath, StringComparison.OrdinalIgnoreCase) && context.Request.HasFormContentType)
        {
            return await CheckTokenRequestAsync(context);
        }
        if (path.Equals(LoginPath, StringComparison.OrdinalIgnoreCase))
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
            return await CheckSignInAsync(context, form[UserNameField].ToString(), form[ClientIdField].ToString(), openIdError: true);
        }
        if (string.Equals(grantType, ImpersonateGrant, StringComparison.Ordinal))
        {
            return await CheckImpersonationAsync(context, form[UserIdField].ToString(), form[ClientIdField].ToString());
        }
        return false;
    }

    private static async Task<bool> CheckLoginRequestAsync(HttpContext context)
    {
        context.Request.EnableBuffering();
        var userName = await ReadLoginUserNameAsync(context.Request);
        context.Request.Body.Position = 0;
        return await CheckSignInAsync(context, userName, null, openIdError: false);
    }

    internal static async Task<string> ReadLoginUserNameAsync(HttpRequest request)
    {
        try
        {
            using var document = await JsonDocument.ParseAsync(request.Body, JsonOptions, request.HttpContext.RequestAborted);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }
            var property = document.RootElement.EnumerateObject()
                .FirstOrDefault(p => string.Equals(p.Name, LoginUserNameProperty, StringComparison.OrdinalIgnoreCase));
            return property.Value.ValueKind == JsonValueKind.String ? property.Value.GetString() : null;
        }
        catch (JsonException)
        {
            // not JSON: the platform answers it
            return null;
        }
    }

    private static async Task<bool> CheckSignInAsync(HttpContext context, string userName, string client, bool openIdError)
    {
        var services = context.RequestServices;
        var snapshot = await services.GetRequiredService<IGuardEnforcementSettings>().GetAsync();
        var ipAddress = ResolveIpAddress(context);

        if (snapshot.RateLimited)
        {
            var limiter = services.GetRequiredService<GuardRateLimiter>();
            if (!limiter.TryAcquire(SignInKeyPrefix + (ipAddress ?? Anonymous), snapshot.SignInPerMinute, out var retryAfter))
            {
                GuardResponses.SetRetryAfter(context.Response, retryAfter);
                await GuardResponses.WriteProblemAsync(context.Response, GuardResponses.RateLimited(snapshot.Level));
                return true;
            }
        }

        // sign-in has no rules: only lockdown decides on it
        if (snapshot.Level < GuardLevel.Lockdown || string.IsNullOrEmpty(userName))
        {
            return false;
        }

        // lockdown closes the backoffice, not the store: customers keep signing in (an unknown name fails on its own)
        if (await IsStorefrontCustomerOrUnknownAsync(services, userName))
        {
            return false;
        }

        var signIn = new GuardContext
        {
            Operation = GuardOperations.SignIn,
            Actor = userName,
            Client = string.IsNullOrEmpty(client) ? null : client,
            IpAddress = ipAddress,
            TargetKey = userName,
            TargetName = userName,
            Old = new Dictionary<string, object> { [GuardUserStates.UserName] = userName },
            New = new Dictionary<string, object> { [GuardUserStates.UserName] = userName },
            Summary = $"Sign in as {userName}",
        };
        var decision = await services.GetRequiredService<IGuardService>().EvaluateAsync(signIn, context.RequestAborted);
        if (decision.Allowed)
        {
            return false;
        }
        await WriteStopAsync(context, decision, signIn, openIdError);
        return true;
    }

    private static async Task<bool> IsStorefrontCustomerOrUnknownAsync(IServiceProvider services, string userName)
    {
        var loader = services.GetRequiredService<IGuardStateLoader>();
        var user = await loader.FindUserByNameAsync(userName);
        if (user is null)
        {
            return true;
        }
        if (user.IsAdministrator || !GuardPrivileges.IsCustomer(user.UserType))
        {
            return false;
        }
        var roles = await GuardUserStates.ResolveRolesAsync(loader, user.Roles ?? []);
        return !GuardUserStates.IsPrivileged(user, roles);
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

/// <summary>Puts <see cref="SecurityGuardMiddleware"/> at the very start of the request pipeline.</summary>
public class SecurityGuardStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
    {
        return app =>
        {
            app.UseMiddleware<SecurityGuardMiddleware>();
            next(app);
        };
    }
}


using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using OpenIddict.Abstractions;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;
using VirtoCommerce.SecurityPosture.Web.Guard;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Security Guard enforcement: the contexts built from platform requests, the filter's 403, the sign-in middleware and
/// rate limit, and the after-the-fact detector.
/// </summary>
public class GuardEnforcementTests
{
    private const string AdminRoleId = "r-admin";
    private const string AdminRole = "Security admin";
    private const string ViewerRoleId = "r-viewer";
    private const string ViewerRole = "Catalog viewer";
    private const string Actor = "alice";

    // ---- contexts ----

    [Fact]
    public async Task UserCreate_WithAPrivilegedRole_OldHasTheSameKeysEmpty_NewNamesTheAddedRoles()
    {
        var loader = NewLoader();
        var user = new ApplicationUser { UserName = "elena", UserType = "Manager", Roles = [new Role { Name = AdminRole }] };

        var context = await BuildSingleAsync(loader, "POST", "api/platform/security/users/create", new() { ["newUser"] = user });

        Assert.Equal(GuardOperations.UserChanging, context.Operation);
        Assert.Equal(Actor, context.Actor);
        Assert.Equal("elena", context.TargetKey);
        foreach (var key in context.Old.Keys)
        {
            Assert.True(context.New.ContainsKey(key), key);
        }
        Assert.Equal(string.Empty, context.Old["userName"]);
        Assert.Equal(false, context.Old["privileged"]);
        Assert.Empty((IList<object>)context.Old["roles"]);
        Assert.Equal("Added", context.New["state"]);
        Assert.Equal(true, context.New["privileged"]);
        Assert.Equal(new object[] { AdminRole }, (IList<object>)context.New["addedRoles"]);
        Assert.Equal(new object[] { AdminRole }, (IList<object>)context.New["addedPrivilegedRoles"]);
    }

    [Fact]
    public async Task StorefrontCustomerRegistration_IsNotEvaluated()
    {
        var user = new ApplicationUser { UserName = "shopper@example.com", UserType = "Customer", Roles = [] };

        var result = await BuildAsync(NewLoader(), "POST", "api/platform/security/users/create", new() { ["newUser"] = user });

        Assert.Empty(result.Contexts);
        Assert.Null(result.Refusal);
    }

    [Fact]
    public async Task UserUpdate_MakingAnAdministrator_DiffsOldAndNew_AndKeepsRolesWhenNoneArePosted()
    {
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", Roles = [new Role { Id = ViewerRoleId, Name = ViewerRole }] });
        var posted = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true, Roles = null };

        var context = await BuildSingleAsync(loader, "PUT", "api/platform/security/users", new() { ["user"] = posted });

        Assert.Equal(false, context.Old["isAdministrator"]);
        Assert.Equal(true, context.New["isAdministrator"]);
        Assert.Equal(true, context.New["privileged"]);
        Assert.Equal(new object[] { ViewerRole }, (IList<object>)context.New["roles"]);
        Assert.Empty((IList<object>)context.New["addedRoles"]);
        Assert.Equal("Modified", context.New["state"]);
        Assert.Contains("Administrator", context.Summary);
    }

    [Fact]
    public async Task UserDelete_OfABackofficeUser_IsEvaluatedPerUser_CustomersAreNot()
    {
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", Roles = [] });
        loader.Users.Add(new ApplicationUser { Id = "u2", UserName = "shopper", UserType = "Customer", Roles = [] });

        var result = await BuildAsync(loader, "DELETE", "api/platform/security/users", new() { ["names"] = new[] { "elena", "shopper" } });

        var context = Assert.Single(result.Contexts);
        Assert.Equal("elena", context.TargetKey);
        Assert.Equal("Deleted", context.New["state"]);
        Assert.Equal("Manager", context.New["userType"]);
    }

    [Fact]
    public async Task Password_OfAnotherUser_IsEvaluated_OwnPasswordIsNot()
    {
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true, Roles = [] });
        loader.Users.Add(new ApplicationUser { Id = "u2", UserName = Actor, UserType = "Manager", Roles = [] });

        var other = await BuildSingleAsync(loader, "POST", "api/platform/security/users/{userName}/resetpassword", new() { ["userName"] = "elena", ["request"] = new object() });
        var own = await BuildAsync(loader, "POST", "api/platform/security/users/{userName}/changepassword", new() { ["userName"] = Actor });

        Assert.Equal(GuardOperations.UserPassword, other.Operation);
        Assert.Equal(new[] { "userName", "userType", "isAdministrator", "privileged" }.Order(), other.New.Keys.Order());
        Assert.Equal(true, other.New["privileged"]);
        Assert.Empty(own.Contexts);
    }

    [Fact]
    public async Task RoleUpdate_AddingAPrivilegedPermission_IsListed()
    {
        var loader = NewLoader();
        var role = new Role
        {
            Id = ViewerRoleId,
            Name = ViewerRole,
            Permissions = [new Permission { Name = "catalog:read" }, new Permission { Name = "platform:security:update" }],
        };

        var context = await BuildSingleAsync(loader, "PUT", "api/platform/security/roles", new() { ["role"] = role });

        Assert.Equal(GuardOperations.RoleChanging, context.Operation);
        Assert.Equal(new object[] { "catalog:read" }, (IList<object>)context.Old["permissions"]);
        Assert.Equal(new object[] { "platform:security:update" }, (IList<object>)context.New["addedPrivilegedPermissions"]);
        Assert.Equal("Modified", context.New["state"]);
    }

    [Fact]
    public async Task ApiKey_ForAnAdministrator_HasOwnerPrivileged()
    {
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u1", UserName = "admin", IsAdministrator = true, Roles = [] });
        var key = new UserApiKey { UserId = "u1", IsActive = true };

        var context = await BuildSingleAsync(loader, "POST", "api/platform/security/users/apikeys", new() { ["userApiKey"] = key });

        Assert.Equal(GuardOperations.ApiKeySaving, context.Operation);
        Assert.Equal("admin", context.TargetKey);
        Assert.Equal(true, context.New["ownerPrivileged"]);
        Assert.Equal(true, context.New["isActive"]);
        Assert.Equal(false, context.Old["isActive"]);
        Assert.Equal(string.Empty, context.Old["userName"]);
    }

    [Fact]
    public async Task OAuthApp_WithANewRedirectUri_ListsOnlyTheAddedOne()
    {
        var loader = NewLoader();
        loader.Apps.Add(new GuardOAuthAppInfo { ClientId = "erp", GrantTypes = ["authorization_code"], RedirectUris = ["https://erp.example.com/cb"], RequirePkce = true });
        var descriptor = new OpenIddictApplicationDescriptor { ClientId = "erp" };
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);
        descriptor.Permissions.Add(OpenIddictConstants.Permissions.GrantTypes.ClientCredentials);
        descriptor.RedirectUris.Add(new Uri("https://erp.example.com/cb"));
        descriptor.RedirectUris.Add(new Uri("https://evil.example.net/cb"));

        var context = await BuildSingleAsync(loader, "POST", "api/platform/oauthapps", new() { ["descriptor"] = descriptor });

        Assert.Equal(GuardOperations.OAuthAppSaving, context.Operation);
        Assert.Equal(new object[] { "https://evil.example.net/cb" }, (IList<object>)context.New["addedRedirectUris"]);
        Assert.Contains("client_credentials", (IList<object>)context.New["grantTypes"]);
        Assert.Equal(true, context.Old["requirePkce"]);
        Assert.Equal(false, context.New["requirePkce"]);
    }

    [Fact]
    public async Task ModuleInstall_ListsTheModuleIds()
    {
        var modules = new[] { new ModuleInstallRequest("VirtoCommerce.Catalog"), new ModuleInstallRequest("Acme.Backdoor") };

        var context = await BuildSingleAsync(NewLoader(), "POST", "api/platform/modules/install/v2", new() { ["modules"] = modules });

        Assert.Equal(GuardOperations.ModuleChanging, context.Operation);
        Assert.Equal(new object[] { "VirtoCommerce.Catalog", "Acme.Backdoor" }, (IList<object>)context.New["modules"]);
        Assert.Equal("install", context.New["action"]);
    }

    [Fact]
    public async Task Settings_UnchangedValues_AreNotEvaluated_AChangedSecuritySettingIs()
    {
        var loader = NewLoader();
        loader.Settings["VirtoCommerce.Platform.Security.AccountLockout.Enabled"] = true;
        loader.Settings["Catalog.PageSize"] = 20;
        loader.Settings["SecurityPosture.Guard.Mode"] = "Protect";

        var unchanged = await BuildAsync(loader, "POST", "api/platform/settings", new()
        {
            ["objectSettings"] = new[]
            {
                new ObjectSettingEntry { Name = "VirtoCommerce.Platform.Security.AccountLockout.Enabled", Value = true },
                new ObjectSettingEntry { Name = "SecurityPosture.Guard.Mode", Value = "Protect" },
            },
        });
        var changed = await BuildAsync(loader, "POST", "api/platform/settings/v2/global/values", new()
        {
            ["values"] = new Dictionary<string, object> { ["VirtoCommerce.Platform.Security.AccountLockout.Enabled"] = false, ["Catalog.PageSize"] = 50L },
        });

        Assert.Empty(unchanged.Contexts);
        Assert.Null(unchanged.Refusal);
        var context = Assert.Single(changed.Contexts);
        Assert.Equal(GuardOperations.SettingSaving, context.Operation);
        Assert.Equal(new object[] { "VirtoCommerce.Platform.Security.AccountLockout.Enabled" }, (IList<object>)context.New["securityNames"]);
        Assert.Equal(2, ((IList<object>)context.New["names"]).Count);
    }

    [Theory]
    [InlineData("SecurityPosture.Guard.Mode", "Off")]
    [InlineData("SecurityPosture.Guard.Mode", "Observe")]
    public async Task GuardState_IsAlwaysRefusedThroughTheSettingsApi(string name, string value)
    {
        var loader = NewLoader();
        loader.Settings["SecurityPosture.Guard.Mode"] = "Protect";
        var arguments = new Dictionary<string, object> { ["values"] = new Dictionary<string, object> { [name] = value } };
        var endpoint = GuardEndpoints.Match("POST", "api/platform/settings/v2/global/values");

        var refused = await new GuardContextBuilder(loader).BuildAsync(endpoint, arguments, new GuardCaller(Actor, null, null));

        Assert.Equal(GuardContextBuilder.GuardSettingsRefusal, refused.Refusal);
        Assert.Empty(refused.Contexts);
    }

    [Fact]
    public async Task SettingsV2_ReplaceAll_IsRefused_BecauseItResetsTheGuardSettings()
    {
        var arguments = new Dictionary<string, object> { ["values"] = new Dictionary<string, object> { ["Catalog.PageSize"] = 50L }, ["replaceAll"] = true };

        var result = await BuildAsync(NewLoader(), "POST", "api/platform/settings/v2/global/values", arguments);

        Assert.Equal(GuardContextBuilder.ReplaceAllRefusal, result.Refusal);
    }

    [Theory]
    [InlineData("platform:security:create", true)]
    [InlineData("platform:module:manage", true)]
    [InlineData("platform:setting:update", true)]
    [InlineData("security-posture:approve", true)]
    [InlineData("platform:setting:read", false)]
    [InlineData("catalog:update", false)]
    public void PrivilegedPermissions(string permission, bool privileged)
    {
        Assert.Equal(privileged, GuardPrivileges.IsPrivilegedPermission(permission));
    }

    [Fact]
    public void Endpoints_AreMatchedByMethodAndTemplate()
    {
        Assert.Equal(GuardEndpointKind.UserCreate, GuardEndpoints.Match("post", "/api/platform/security/users/create").Kind);
        Assert.Null(GuardEndpoints.Match("GET", "api/platform/security/users/create"));
        Assert.Null(GuardEndpoints.Match("POST", "api/platform/security/users/search"));
    }

    // ---- filter ----

    [Fact]
    public async Task Filter_WhenApprovalIsNeeded_AnswersProblemJson403_AndTheActionDoesNotRun()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.RequireApproval, Mode = GuardMode.Protect, RuleId = "VC-GUARD-002", RequestId = "req-7", RequestNumber = "GR-0007", Message = "Making elena an Administrator needs a second person's approval." } };
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", Roles = [] });
        var (filter, settings) = NewFilter(guard, loader);
        var context = NewActionContext("PUT", "api/platform/security/users", new() { ["user"] = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true } });
        var ran = false;

        await RunFilterAsync(filter, context, () => { ran = true; return Task.FromResult<ActionExecutedContext>(null); });

        Assert.False(ran);
        var result = Assert.IsType<ContentResult>(context.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        Assert.Equal("application/problem+json", result.ContentType);
        using var json = JsonDocument.Parse(result.Content);
        var root = json.RootElement;
        Assert.Equal("Stopped by Security Guard", root.GetProperty("title").GetString());
        Assert.Equal("GR-0007", root.GetProperty("requestNumber").GetString());
        Assert.Equal("RequireApproval", root.GetProperty("action").GetString());
        Assert.Equal("VC-GUARD-002", root.GetProperty("rule").GetString());
        Assert.Equal(root.GetProperty("detail").GetString(), root.GetProperty("message").GetString());
        Assert.Equal("Protect", root.GetProperty("mode").GetString());
        Assert.Equal(Actor, Assert.Single(guard.Contexts).Actor);
        Assert.NotNull(settings);
    }

    [Fact]
    public async Task Filter_WhenTheCheckFailsInProtect_RefusesWith503_AndTheActionDoesNotRun()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.Allow } };
        var loader = NewLoader();
        loader.Broken = true;
        var (filter, _) = NewFilter(guard, loader, new GuardEnforcementSnapshot { Mode = GuardMode.Protect });
        var context = NewActionContext("PUT", "api/platform/security/users", new() { ["user"] = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true } });
        var ran = false;

        await RunFilterAsync(filter, context, () => { ran = true; return Task.FromResult<ActionExecutedContext>(null); });

        Assert.False(ran);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, Assert.IsType<ContentResult>(context.Result).StatusCode);
        Assert.False(GuardRequestInfo.IsChecked(context.HttpContext));
    }

    [Fact]
    public async Task Filter_WhenTheCheckFailsInObserve_RunsTheAction_ButLeavesItToTheAfterTheFactRecord()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.Allow } };
        var loader = NewLoader();
        loader.Broken = true;
        var (filter, _) = NewFilter(guard, loader, new GuardEnforcementSnapshot { Mode = GuardMode.Observe });
        var context = NewActionContext("PUT", "api/platform/security/users", new() { ["user"] = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true } });
        var ran = false;

        await RunFilterAsync(filter, context, () => { ran = true; return Task.FromResult<ActionExecutedContext>(null); });

        Assert.True(ran);
        Assert.Null(context.Result);
        // not marked: the detector of user changes records it after the fact instead of skipping it
        Assert.False(GuardRequestInfo.IsChecked(context.HttpContext));
    }

    [Fact]
    public void Gate_MatchesEachActionOnce_AndIgnoresUnguardedActions()
    {
        var gate = new SecurityGuardGate();
        var guarded = new ActionDescriptor { AttributeRouteInfo = new AttributeRouteInfo { Template = "api/platform/security/users" } };
        var other = new ActionDescriptor { AttributeRouteInfo = new AttributeRouteInfo { Template = "api/catalog/products" } };

        Assert.Equal(GuardOperations.UserChanging, gate.Match(guarded, "PUT")?.Operation);
        Assert.Same(gate.Match(guarded, "PUT"), gate.Match(guarded, "PUT"));
        Assert.Null(gate.Match(guarded, "GET"));
        Assert.Null(gate.Match(other, "POST"));
    }

    [Fact]
    public async Task Filter_WhenAllowed_RunsTheAction_AndMarksTheUserChangeAsChecked()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.Notify } };
        var (filter, _) = NewFilter(guard, NewLoader());
        var context = NewActionContext("POST", "api/platform/security/users/create", new() { ["newUser"] = new ApplicationUser { UserName = "bob", UserType = "Manager", Roles = [] } });
        var ran = false;

        await RunFilterAsync(filter, context, () => { ran = true; return Task.FromResult<ActionExecutedContext>(null); });

        Assert.True(ran);
        Assert.Null(context.Result);
        Assert.True(GuardRequestInfo.IsChecked(context.HttpContext));
        Assert.Single(guard.Contexts);
    }

    [Fact]
    public async Task Filter_RateLimitsTheSecurityApiPerUser_InProtect()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.Allow } };
        var (filter, _) = NewFilter(guard, NewLoader(), new GuardEnforcementSnapshot { Mode = GuardMode.Protect, SecurityApiPerMinute = 2 });
        ActionExecutingContext last = null;

        for (var i = 0; i < 3; i++)
        {
            last = NewActionContext("PUT", "api/platform/security/roles", new() { ["role"] = new Role { Name = $"r{i}", Permissions = [] } });
            await RunFilterAsync(filter, last, () => Task.FromResult<ActionExecutedContext>(null));
        }

        var result = Assert.IsType<ContentResult>(last.Result);
        Assert.Equal(StatusCodes.Status429TooManyRequests, result.StatusCode);
        Assert.True(last.HttpContext.Response.Headers.ContainsKey("Retry-After"));
    }

    [Fact]
    public async Task Filter_RefusesTheGuardMode_WithoutAskingTheGuard()
    {
        var guard = new FakeGuard();
        var loader = NewLoader();
        loader.Settings["SecurityPosture.Guard.Mode"] = "Protect";
        var (filter, _) = NewFilter(guard, loader);
        var context = NewActionContext("POST", "api/platform/settings", new()
        {
            ["objectSettings"] = new[] { new ObjectSettingEntry { Name = "SecurityPosture.Guard.Mode", Value = "Off" } },
        });

        await RunFilterAsync(filter, context, () => Task.FromResult<ActionExecutedContext>(null));

        var result = Assert.IsType<ContentResult>(context.Result);
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        Assert.Contains("Security › Security Guard", JsonDocument.Parse(result.Content).RootElement.GetProperty("message").GetString());
        Assert.Empty(guard.Contexts);
    }

    [Fact]
    public async Task Filter_InOffMode_ChecksNothing()
    {
        var guard = new FakeGuard();
        var (filter, _) = NewFilter(guard, NewLoader(), new GuardEnforcementSnapshot { Mode = GuardMode.Off });
        var context = NewActionContext("PUT", "api/platform/security/users", new() { ["user"] = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true } });
        var ran = false;

        await RunFilterAsync(filter, context, () => { ran = true; return Task.FromResult<ActionExecutedContext>(null); });

        Assert.True(ran);
        Assert.Empty(guard.Contexts);

        // the guard's own state stays out of the settings API even then
        var loader = NewLoader();
        loader.Settings["SecurityPosture.Guard.Mode"] = "Off";
        var (offFilter, _) = NewFilter(guard, loader, new GuardEnforcementSnapshot { Mode = GuardMode.Off });
        var settings = NewActionContext("POST", "api/platform/settings", new()
        {
            ["objectSettings"] = new[] { new ObjectSettingEntry { Name = "SecurityPosture.Guard.Mode", Value = "Observe" } },
        });
        await RunFilterAsync(offFilter, settings, () => Task.FromResult<ActionExecutedContext>(null));
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ContentResult>(settings.Result).StatusCode);
    }

    [Fact]
    public async Task OtherGuardSettings_GoToTheGuard()
    {
        var loader = NewLoader();
        loader.Settings["SecurityPosture.Guard.TrustedClients"] = "";
        var endpoint = GuardEndpoints.Match("POST", "api/platform/settings");
        var arguments = new Dictionary<string, object>
        {
            ["objectSettings"] = new[] { new ObjectSettingEntry { Name = "SecurityPosture.Guard.TrustedClients", Value = "erp" } },
        };

        var built = await new GuardContextBuilder(loader).BuildAsync(endpoint, arguments, new GuardCaller(Actor, null, null));

        Assert.Null(built.Refusal);
        var context = Assert.Single(built.Contexts);
        Assert.Equal(new object[] { "SecurityPosture.Guard.TrustedClients" }, (IList<object>)context.New["guardNames"]);
        Assert.Empty((IList<object>)context.New["securityNames"]);
    }

    // ---- middleware ----

    [Theory]
    [InlineData(GuardMode.Observe)]
    [InlineData(GuardMode.Protect)]
    public async Task Middleware_DoesNotAskTheGuardOnSignIn(GuardMode mode)
    {
        var guard = new FakeGuard();
        var http = NewHttpContext(guard, NewLoader(), new GuardEnforcementSnapshot { Mode = mode, SignInPerMinute = 100 });
        SetForm(http, "/connect/token", "grant_type=password&username=elena&password=secret");

        Assert.False(await SecurityGuardMiddleware.TryStopAsync(http));
        Assert.Empty(guard.Contexts);
        // the form can still be read by OpenIddict
        Assert.Equal(0, http.Request.Body.Position);
    }

    [Fact]
    public async Task Middleware_InProtect_LimitsFailedSignInsPerIpAndUser_With429AndRetryAfter()
    {
        var guard = new FakeGuard();
        var snapshot = new GuardEnforcementSnapshot { Mode = GuardMode.Protect, SignInPerMinute = 2 };
        var limiter = new GuardRateLimiter(new FixedClock());
        var answers = new List<bool>();
        HttpContext http = null;

        async Task<bool> SignInAsync(string path, string user, int status)
        {
            http = NewHttpContext(guard, NewLoader(), snapshot, limiter);
            http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.7");
            SetForm(http, path, $"grant_type=password&username={user}&password=wrong");
            var stopped = await SecurityGuardMiddleware.TryStopAsync(http);
            if (!stopped)
            {
                http.Response.StatusCode = status;
                SecurityGuardMiddleware.RecordSignInResult(http);
            }
            return stopped;
        }

        // successful sign-ins don't count
        for (var i = 0; i < 5; i++)
        {
            answers.Add(await SignInAsync("/connect/token", "elena", StatusCodes.Status200OK));
        }
        // two failures, then elena is stopped from this address; a trailing slash changes nothing
        answers.Add(await SignInAsync("/connect/token", "elena", StatusCodes.Status400BadRequest));
        answers.Add(await SignInAsync("/connect/token/", "Elena", StatusCodes.Status400BadRequest));
        answers.Add(await SignInAsync("/connect/token/", "elena", StatusCodes.Status400BadRequest));

        Assert.Equal([false, false, false, false, false, false, false, true], answers);
        Assert.Equal(StatusCodes.Status429TooManyRequests, http.Response.StatusCode);
        Assert.True(int.Parse(http.Response.Headers["Retry-After"].ToString()) >= 1);
        // another user behind the same address (a storefront proxy) still signs in
        Assert.False(await SignInAsync("/connect/token", "bob", StatusCodes.Status200OK));
    }

    [Fact]
    public async Task Middleware_LoginApi_CountsEveryAttemptPerUser_AndLeavesTheBodyReadable()
    {
        var guard = new FakeGuard();
        var snapshot = new GuardEnforcementSnapshot { Mode = GuardMode.Protect, SignInPerMinute = 1 };
        var limiter = new GuardRateLimiter(new FixedClock());
        const string Body = "{\"userName\":\"Elena\",\"password\":\"secret\"}";

        async Task<(bool Stopped, string Body)> LoginAsync(string userName)
        {
            var http = NewHttpContext(guard, NewLoader(), snapshot, limiter);
            http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.9");
            SetBody(http, "/api/platform/security/login/", "application/json", Body.Replace("Elena", userName));
            var stopped = await SecurityGuardMiddleware.TryStopAsync(http);
            using var reader = new StreamReader(http.Request.Body);
            return (stopped, await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
        }

        var first = await LoginAsync("Elena");
        var second = await LoginAsync("elena ");
        var other = await LoginAsync("bob");

        // the body is still there for MVC; the second attempt of the same account (another spelling) is stopped
        Assert.Equal((false, Body), first);
        Assert.True(second.Stopped);
        Assert.False(other.Stopped);
    }

    [Theory]
    [InlineData("admin", "ADMIN")]
    [InlineData(" Elena ", "ELENA")]
    [InlineData(null, "")]
    public void SignInKeys_NormalizeUserNames_AsIdentityDoes(string userName, string expected) =>
        Assert.Equal(expected, SecurityGuardMiddleware.NormalizeUserName(userName));

    [Fact]
    public void Gate_IgnoresNonStandardMethods_WithoutCachingThem()
    {
        var gate = new SecurityGuardGate();
        var action = new ActionDescriptor { AttributeRouteInfo = new AttributeRouteInfo { Template = "api/platform/security/users" } };

        Assert.Null(gate.Match(action, "FOO1"));
        Assert.Equal(GuardOperations.UserChanging, gate.Match(action, "put")?.Operation);
    }

    [Fact]
    public async Task Middleware_InProtect_LimitsFailedSignInsPerIp_OverAllUserNames()
    {
        var guard = new FakeGuard();
        var snapshot = new GuardEnforcementSnapshot { Mode = GuardMode.Protect, SignInPerMinute = 1 };
        var limiter = new GuardRateLimiter(new FixedClock());
        var stopped = false;

        for (var i = 0; i <= SecurityGuardMiddleware.PerIpFactor && !stopped; i++)
        {
            var http = NewHttpContext(guard, NewLoader(), snapshot, limiter);
            http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.8");
            SetForm(http, "/connect/token", $"grant_type=password&username=user{i}&password=wrong");
            stopped = await SecurityGuardMiddleware.TryStopAsync(http);
            http.Response.StatusCode = StatusCodes.Status400BadRequest;
            SecurityGuardMiddleware.RecordSignInResult(http);
        }

        // credential stuffing over many user names from one address is stopped at ten times the per-user limit
        Assert.True(stopped);
    }

    [Fact]
    public async Task Middleware_Impersonation_IsEvaluatedWithTheImpersonatedUser()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.RequireApproval, RequestNumber = "GR-0009" } };
        var loader = NewLoader();
        loader.Users.Add(new ApplicationUser { Id = "u9", UserName = "buyer", UserType = "Customer", Roles = [] });
        var http = NewHttpContext(guard, loader, new GuardEnforcementSnapshot { Mode = GuardMode.Protect, SignInPerMinute = 100 });
        http.User = Principal(Actor);
        SetForm(http, "/connect/token", "grant_type=impersonate&user_id=u9");

        Assert.True(await SecurityGuardMiddleware.TryStopAsync(http));
        var context = Assert.Single(guard.Contexts);
        Assert.Equal(GuardOperations.Impersonation, context.Operation);
        Assert.Equal(Actor, context.Actor);
        Assert.Equal("buyer", context.New["userName"]);
        Assert.Equal("Customer", context.Old["userType"]);
        Assert.Equal(StatusCodes.Status400BadRequest, http.Response.StatusCode);
    }

    // ---- detector ----

    [Fact]
    public async Task Detector_SkipsAUserChangeTheFilterChecked()
    {
        var guard = new FakeGuard();
        var http = new DefaultHttpContext();
        GuardRequestInfo.MarkChecked(http);
        var detector = NewDetector(guard, NewLoader(), http);

        await detector.Handle(new UserChangingEvent([new GenericChangedEntry<ApplicationUser>(new ApplicationUser { UserName = "x", IsAdministrator = true }, EntryState.Added)]));

        Assert.Empty(guard.Contexts);
    }

    [Fact]
    public async Task Detector_RecordsAnUncheckedChange_AfterTheFact_ButNotCustomersOrSignIns()
    {
        var guard = new FakeGuard { Next = new GuardDecision { Action = GuardAction.Block } };
        var detector = NewDetector(guard, NewLoader(), httpContext: null);
        var before = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", Roles = [] };
        var promoted = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", IsAdministrator = true, Roles = [] };
        var signedIn = new ApplicationUser { Id = "u1", UserName = "elena", UserType = "Manager", LastLoginDate = DateTime.UtcNow, Roles = [] };
        var customer = new ApplicationUser { UserName = "shopper", UserType = "Customer", Roles = [] };

        await detector.Handle(new UserChangingEvent(
        [
            new GenericChangedEntry<ApplicationUser>(promoted, before, EntryState.Modified),
            new GenericChangedEntry<ApplicationUser>(signedIn, before, EntryState.Modified),
            new GenericChangedEntry<ApplicationUser>(customer, EntryState.Added),
        ]));

        var context = Assert.Single(guard.Contexts);
        Assert.True(context.AfterTheFact);
        Assert.Equal(GuardUserChangeDetector.SystemActor, context.Actor);
        Assert.Equal(true, context.New["isAdministrator"]);
    }

    // ---- helpers ----

    private static FakeLoader NewLoader()
    {
        var loader = new FakeLoader();
        loader.Roles.Add(new GuardRoleInfo { Id = AdminRoleId, Name = AdminRole, Permissions = ["platform:security:update"] });
        loader.Roles.Add(new GuardRoleInfo { Id = ViewerRoleId, Name = ViewerRole, Permissions = ["catalog:read"] });
        return loader;
    }

    private static Task<GuardBuildResult> BuildAsync(FakeLoader loader, string method, string template, Dictionary<string, object> arguments) =>
        new GuardContextBuilder(loader).BuildAsync(GuardEndpoints.Match(method, template), arguments, new GuardCaller(Actor, null, "198.51.100.1"));

    private static async Task<GuardContext> BuildSingleAsync(FakeLoader loader, string method, string template, Dictionary<string, object> arguments) =>
        Assert.Single((await BuildAsync(loader, method, template, arguments)).Contexts);

    /// <summary>What the gate does: a guarded endpoint goes through the check, anything else runs as it is.</summary>
    private static Task RunFilterAsync(SecurityGuardFilter filter, ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var endpoint = new SecurityGuardGate().Match(context.ActionDescriptor, context.HttpContext.Request.Method);
        return endpoint is null ? next() : filter.ExecuteAsync(context, endpoint, next);
    }

    private static (SecurityGuardFilter, FakeSettings) NewFilter(FakeGuard guard, FakeLoader loader, GuardEnforcementSnapshot snapshot = null)
    {
        var settings = new FakeSettings(snapshot ?? new GuardEnforcementSnapshot());
        var filter = new SecurityGuardFilter(guard, new GuardContextBuilder(loader), settings, new GuardRateLimiter(new FixedClock()), NullLogger<SecurityGuardFilter>.Instance);
        return (filter, settings);
    }

    private static ActionExecutingContext NewActionContext(string method, string template, Dictionary<string, object> arguments)
    {
        var http = new DefaultHttpContext { User = Principal(Actor) };
        http.Request.Method = method;
        var descriptor = new ActionDescriptor { AttributeRouteInfo = new AttributeRouteInfo { Template = template } };
        return new ActionExecutingContext(new ActionContext(http, new RouteData(), descriptor), [], arguments, controller: null);
    }

    private static ClaimsPrincipal Principal(string name) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, name)], authenticationType: "test"));

    private static DefaultHttpContext NewHttpContext(FakeGuard guard, FakeLoader loader, GuardEnforcementSnapshot snapshot, GuardRateLimiter limiter = null)
    {
        var services = new ServiceCollection()
            .AddSingleton<IGuardService>(guard)
            .AddSingleton<IGuardStateLoader>(loader)
            .AddSingleton<IGuardEnforcementSettings>(new FakeSettings(snapshot))
            .AddSingleton(limiter ?? new GuardRateLimiter(new FixedClock()))
            .BuildServiceProvider();
        var http = new DefaultHttpContext { RequestServices = services };
        http.Response.Body = new MemoryStream();
        return http;
    }

    private static void SetForm(HttpContext http, string path, string form) =>
        SetBody(http, path, "application/x-www-form-urlencoded", form);

    private static void SetBody(HttpContext http, string path, string contentType, string body)
    {
        http.Request.Method = "POST";
        http.Request.Path = path;
        http.Request.ContentType = contentType;
        var bytes = Encoding.UTF8.GetBytes(body);
        http.Request.Body = new MemoryStream(bytes);
        http.Request.ContentLength = bytes.Length;
    }

    private static async Task<JsonElement> ReadBodyAsync(HttpContext http)
    {
        http.Response.Body.Position = 0;
        using var reader = new StreamReader(http.Response.Body);
        return JsonDocument.Parse(await reader.ReadToEndAsync()).RootElement.Clone();
    }

    private static GuardUserChangeDetector NewDetector(FakeGuard guard, FakeLoader loader, HttpContext httpContext)
    {
        var services = new ServiceCollection()
            .AddSingleton<IGuardService>(guard)
            .AddSingleton<IGuardStateLoader>(loader)
            .BuildServiceProvider();
        return new GuardUserChangeDetector(services.GetRequiredService<IServiceScopeFactory>(), new HttpContextAccessor { HttpContext = httpContext },
            NullLogger<GuardUserChangeDetector>.Instance);
    }

    private sealed class FixedClock : ISecurityPostureClock
    {
        public DateTime UtcNow { get; } = new(2026, 12, 1, 10, 0, 30, DateTimeKind.Utc);
    }

    private sealed class FakeSettings(GuardEnforcementSnapshot snapshot) : IGuardEnforcementSettings
    {
        public Task<GuardEnforcementSnapshot> GetAsync() => Task.FromResult(snapshot);
    }

    private sealed class FakeGuard : IGuardService
    {
        public List<GuardContext> Contexts { get; } = [];
        public GuardDecision Next { get; set; } = new() { Action = GuardAction.Allow };

        public Task<GuardDecision> EvaluateAsync(GuardContext context, CancellationToken cancellationToken = default)
        {
            Contexts.Add(context);
            return Task.FromResult(Next);
        }

        public Task<GuardStatus> GetStatusAsync() => throw new NotSupportedException();
        public Task<GuardStatus> SetModeAsync(GuardModeRequest request, string actor) => throw new NotSupportedException();
        public Task<GuardRequest> GiveAccessAsync(GuardAccessRequest request, string actor, bool canGive) => throw new NotSupportedException();
        public Task<GuardRequest> RevokeAccessAsync(string id, string actor, string comment) => throw new NotSupportedException();
        public Task<GuardEmergencyResult> EmergencyStopAsync(string actor, string comment) => throw new NotSupportedException();
        public Task<GuardRequest> WithdrawAsync(string requestId, string actor, string comment) => throw new NotSupportedException();
        public Task<GuardEventSearchResult> SearchEventsAsync(GuardEventSearchCriteria criteria) => throw new NotSupportedException();
        public Task<GuardEvent> GetEventAsync(string id) => throw new NotSupportedException();
        public Task<GuardRequestSearchResult> SearchRequestsAsync(GuardRequestSearchCriteria criteria) => throw new NotSupportedException();
        public Task<GuardRequest> GetRequestAsync(string id) => throw new NotSupportedException();
        public Task<GuardRequest> ApproveAsync(string requestId, string approver, string comment) => throw new NotSupportedException();
        public Task<GuardRequest> RejectAsync(string requestId, string approver, string comment) => throw new NotSupportedException();
        public Task<IList<GuardRule>> GetRulesAsync() => throw new NotSupportedException();
        public Task ExpireAsync() => throw new NotSupportedException();
    }

    private sealed class FakeLoader : IGuardStateLoader
    {
        public List<ApplicationUser> Users { get; } = [];
        public List<GuardRoleInfo> Roles { get; } = [];
        /// <summary>Makes every user lookup fail, as an unreachable database would.</summary>
        public bool Broken { get; set; }
        public List<UserApiKey> Keys { get; } = [];
        public List<GuardOAuthAppInfo> Apps { get; } = [];
        public Dictionary<string, object> Settings { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<ApplicationUser> FindUserByIdAsync(string id) =>
            Broken ? throw new InvalidOperationException("database down") : Task.FromResult(Users.Find(u => u.Id == id));

        public Task<ApplicationUser> FindUserByNameAsync(string userName) =>
            Broken ? throw new InvalidOperationException("database down")
                : Task.FromResult(Users.Find(u => string.Equals(u.UserName, userName, StringComparison.OrdinalIgnoreCase)));

        public Task<GuardRoleInfo> FindRoleAsync(string id, string name) =>
            Task.FromResult(Roles.Find(r => r.Id == id) ?? Roles.Find(r => name != null && string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)));

        public Task<UserApiKey> FindApiKeyAsync(string id) => Task.FromResult(Keys.Find(k => k.Id == id));

        public Task<GuardOAuthAppInfo> FindOAuthAppAsync(string clientId) => Task.FromResult(Apps.Find(a => a.ClientId == clientId));

        public Task<IDictionary<string, object>> GetSettingValuesAsync(IList<string> names) =>
            Task.FromResult<IDictionary<string, object>>(Settings.Where(s => names.Contains(s.Key, StringComparer.OrdinalIgnoreCase)).ToDictionary(s => s.Key, s => s.Value));
    }
}

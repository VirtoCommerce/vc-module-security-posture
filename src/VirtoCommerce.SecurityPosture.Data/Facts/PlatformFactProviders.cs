using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.Platform.Core.Security.SignInLog;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Environment, version and host filtering.</summary>
public class InstallationFactProvider(IWebHostEnvironment environment, IConfiguration configuration) : IFactProvider
{
    public string Area => "installation";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["environment"] = environment.EnvironmentName,
            ["platformVersion"] = PlatformVersion.CurrentVersion.ToString(),
            ["allowedHosts"] = configuration["AllowedHosts"] ?? "*",
            ["forwardedHeaders"] = string.Equals(Environment.GetEnvironmentVariable("ASPNETCORE_FORWARDEDHEADERS_ENABLED"), "true", StringComparison.OrdinalIgnoreCase),
        });
    }
}

/// <summary>An allowlist of configuration values. Secrets are never read.</summary>
public class ConfigurationFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "configuration";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        bool Bool(string key, bool fallback) => bool.TryParse(configuration[key], out var b) ? b : fallback;
        long Long(string key, long fallback) => long.TryParse(configuration[key], out var l) ? l : fallback;

        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["swaggerEnabled"] = Bool("VirtoCommerce:Swagger:Enable", true),
            ["graphQLPlaygroundEnabled"] = Bool("VirtoCommerce:GraphQLPlayground:Enable", true),
            ["crudMaxResultWindow"] = Long("Crud:MaxResultWindow", int.MaxValue),
            ["refreshProbingFolderOnStart"] = Bool("VirtoCommerce:RefreshProbingFolderOnStart", true),
            ["allowInsecureHttp"] = Bool("VirtoCommerce:AllowInsecureHttp", false),
            ["demoCredentialsSet"] = !string.IsNullOrEmpty(configuration["VirtoCommerce:DemoCredentials"]),
            ["privateKeyPasswordIsDefault"] = configuration["Auth:PrivateKeyPassword"] == "virto",
            ["redisConfigured"] = !string.IsNullOrEmpty(configuration.GetConnectionString("RedisConnectionString")),
        });
    }
}

/// <summary>Password, lockout, seeded admin, administrators, inactive accounts, who holds the Security Posture roles.</summary>
public class IdentityFactProvider(IServiceProvider services) : IFactProvider
{
    private const int UserPageSize = 500;
    private const int MaxUsersScanned = 20_000;
    private const int InactiveDays = 90;
    private const int MaxRolesScanned = 1_000;

    public string Area => "identity";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var identity = services.GetRequiredService<IOptions<IdentityOptions>>().Value;
        var passwordExtended = OptionsOrDefault<PasswordOptionsExtended>();
        var userExtended = OptionsOrDefault<UserOptionsExtended>();
        var lockoutExtended = OptionsOrDefault<LockoutOptionsExtended>();
        var passwordLogin = OptionsOrDefault<PasswordLoginOptions>();

        using var scope = services.CreateScope();
        var userSearch = scope.ServiceProvider.GetRequiredService<IUserSearchService>();

        var counts = new UserCounts(DateTime.UtcNow);
        var roleHolders = new List<(string UserId, IList<string> RoleIds)>();
        for (var skip = 0; skip < MaxUsersScanned; skip += UserPageSize)
        {
            var page = await userSearch.SearchUsersAsync(new UserSearchCriteria { Skip = skip, Take = UserPageSize });
            foreach (var user in page.Results)
            {
                counts.Add(user);
                // administrators hold every permission without a role; the roles are about the people who don't
                if (!user.IsAdministrator && IsActive(user) && user.Roles?.Count > 0)
                {
                    roleHolders.Add((user.Id, user.Roles.Select(r => r.Id).ToList()));
                }
            }
            if (page.Results.Count < UserPageSize)
            {
                break;
            }
        }

        var facts = BuildFacts(identity, passwordExtended, userExtended, lockoutExtended, passwordLogin, counts);
        facts["securityRoles"] = await SecurityRolesAsync(scope.ServiceProvider.GetRequiredService<RoleManager<Role>>(), roleHolders);
        return facts;
    }

    private static bool IsActive(ApplicationUser user) => user.LockoutEnd is null || user.LockoutEnd < DateTimeOffset.UtcNow;

    /// <summary>
    /// Who can run the posture and who can approve its changes, through roles: officers hold security-posture:manage,
    /// approvers security-posture:approve. A fix or a guard request needs an approver other than the requester.
    /// </summary>
    private static async Task<Dictionary<string, object>> SecurityRolesAsync(RoleManager<Role> roleManager, IList<(string UserId, IList<string> RoleIds)> holders)
    {
        var permissionsByRole = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var roleIds = roleManager.SupportsQueryableRoles ? roleManager.Roles.Select(r => r.Id).Take(MaxRolesScanned).ToList() : [];
        foreach (var id in roleIds.Union(holders.SelectMany(h => h.RoleIds)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // FindByIdAsync loads the role's permissions; a search doesn't
            var role = await roleManager.FindByIdAsync(id);
            permissionsByRole[id] = new HashSet<string>((role?.Permissions ?? []).Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
        }

        bool Grants(IList<string> roles, string permission) => roles.Any(r => permissionsByRole.TryGetValue(r, out var p) && p.Contains(permission));
        var officers = holders.Where(h => Grants(h.RoleIds, Permissions.Manage)).Select(h => h.UserId).ToHashSet();
        var approvers = holders.Where(h => Grants(h.RoleIds, Permissions.Approve)).Select(h => h.UserId).ToHashSet();

        return new Dictionary<string, object>
        {
            ["officers"] = (long)officers.Count,
            ["approvers"] = (long)approvers.Count,
            // someone other than the officer can approve: with one officer who is also the only approver, nothing can be
            ["separateApprover"] = officers.Count > 0 && approvers.Any(a => officers.Any(o => o != a)),
            ["rolesWithManageAndApprove"] = (long)permissionsByRole.Values.Count(p => p.Contains(Permissions.Manage) && p.Contains(Permissions.Approve)),
        };
    }

    private static class Permissions
    {
        public const string Manage = ModuleConstants.Security.Permissions.Manage;
        public const string Approve = ModuleConstants.Security.Permissions.Approve;
    }

    private T OptionsOrDefault<T>() where T : class, new() => services.GetService<IOptions<T>>()?.Value ?? new T();

    private static Dictionary<string, object> BuildFacts(IdentityOptions identity, PasswordOptionsExtended passwordExtended, UserOptionsExtended userExtended,
        LockoutOptionsExtended lockoutExtended, PasswordLoginOptions passwordLogin, UserCounts counts)
    {
        return new Dictionary<string, object>
        {
            ["passwordLoginEnabled"] = passwordLogin.Enabled,
            ["password"] = new Dictionary<string, object>
            {
                ["requiredLength"] = (long)identity.Password.RequiredLength,
                ["requireDigit"] = identity.Password.RequireDigit,
                ["requireNonAlphanumeric"] = identity.Password.RequireNonAlphanumeric,
                ["history"] = (long)(passwordExtended.PasswordHistory ?? 0),
                ["maxAgeDays"] = (long)(userExtended.MaxPasswordAge?.TotalDays ?? 0),
            },
            ["lockout"] = new Dictionary<string, object>
            {
                ["maxFailedAttempts"] = (long)identity.Lockout.MaxFailedAccessAttempts,
                ["durationMinutes"] = (long)identity.Lockout.DefaultLockoutTimeSpan.TotalMinutes,
                ["autoLockInactive"] = lockoutExtended.AutoAccountsLockoutJobEnabled,
                ["inactiveDays"] = (long)lockoutExtended.LockoutMaximumDaysFromLastLogin,
            },
            ["seededAdmin"] = new Dictionary<string, object> { ["exists"] = counts.SeededExists, ["passwordChanged"] = counts.SeededChanged },
            ["administratorCount"] = (long)counts.Administrators,
            ["backofficeUsers"] = (long)counts.Managers,
            ["backofficeLockoutDisabled"] = (long)counts.LockoutDisabled,
            ["inactiveBackofficeUsers90"] = (long)counts.Inactive90,
            ["users"] = (long)counts.Total,
        };
    }

    private sealed class UserCounts(DateTime now)
    {
        public int Administrators { get; private set; }
        public int Total { get; private set; }
        public int Inactive90 { get; private set; }
        public int Managers { get; private set; }
        public int LockoutDisabled { get; private set; }
        public bool SeededExists { get; private set; }
        public bool SeededChanged { get; private set; }

        public void Add(ApplicationUser user)
        {
            Total++;
            if (user.IsAdministrator)
            {
                Administrators++;
            }
            var isBackoffice = user.IsAdministrator || user.UserType is "Administrator" or "Manager";
            if (isBackoffice)
            {
                AddBackoffice(user);
            }
            if (string.Equals(user.UserName, "admin", StringComparison.OrdinalIgnoreCase))
            {
                SeededExists = user.LockoutEnd is null || user.LockoutEnd < DateTimeOffset.UtcNow;
                SeededChanged = user.LastPasswordChangedDate.HasValue && !user.PasswordExpired;
            }
        }

        private void AddBackoffice(ApplicationUser user)
        {
            Managers++;
            if (!user.LockoutEnabled)
            {
                LockoutDisabled++;
            }
            if (user.LastLoginDate.HasValue && (now - user.LastLoginDate.Value).TotalDays > InactiveDays)
            {
                Inactive90++;
            }
        }
    }
}

/// <summary>Back-office session and token lifetimes.</summary>
public class SessionFactProvider(IOptions<AuthorizationOptions> authorization) : IFactProvider
{
    public string Area => "sessions";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var o = authorization.Value;
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["cookieIdleMinutes"] = (long)o.CookieExpireTimeSpan.TotalMinutes,
            ["slidingExpiration"] = o.CookieSlidingExpiration,
            ["accessTokenMinutes"] = (long)o.AccessTokenLifeTime.TotalMinutes,
            ["refreshTokenDays"] = (long)o.RefreshTokenLifeTime.TotalDays,
            ["persistentTokenValidation"] = o.EnablePersistentStorageTokenValidation,
        });
    }
}

/// <summary>Global platform settings, except secret ones (only "is set" is recorded for them).</summary>
public class SettingsFactProvider(ISettingsManager settingsManager) : IFactProvider
{
    public string Area => "settings";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var global = new Dictionary<string, object>();
        var secretsSet = new Dictionary<string, object>();
        foreach (var descriptor in settingsManager.AllRegisteredSettings)
        {
            if (descriptor.IsDictionary)
            {
                continue;
            }
            try
            {
                var setting = await settingsManager.GetObjectSettingAsync(descriptor.Name);
                var value = setting.Value ?? setting.DefaultValue;
                if (descriptor.ValueType == SettingValueType.SecureString)
                {
                    secretsSet[descriptor.Name] = value is string s && s.Length > 0;
                    continue;
                }
                global[descriptor.Name] = value switch
                {
                    int i => (long)i,
                    decimal d => (double)d,
                    DateTime dt => dt.ToString("O"),
                    _ => value,
                };
            }
            catch
            {
                // a setting that can't be read is left out
            }
        }
        return new Dictionary<string, object> { ["global"] = global, ["secretsSet"] = secretsSet };
    }
}

/// <summary>Installed modules and the NuGet packages they ship.</summary>
public class ModuleFactProvider(IModuleService moduleService) : IFactProvider
{
    public string Area => "modules";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var modules = moduleService.GetInstalledModules()
            .GroupBy(m => m.Id).ToDictionary(g => g.Key, g => (object)g.First().Version.ToString());
        return Task.FromResult<object>(modules);
    }
}

/// <summary>
/// Every library the platform runs with, as NuGet package name and version: the assemblies loaded in this process,
/// the .NET and ASP.NET runtime, then what the platform's and the modules' deps.json files list.
/// </summary>
public class PackageFactProvider(IModuleService moduleService) : IFactProvider
{
    public string Area => "packages";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var installed = moduleService.GetInstalledModules().ToList();
        var folders = installed.Where(m => !string.IsNullOrEmpty(m.FullPhysicalPath)).Select(m => (m.Id, Path: Path.GetFullPath(m.FullPhysicalPath))).ToList();
        var assemblies = AppDomain.CurrentDomain.GetAssemblies();
        var packages = new PackageList();

        // what actually runs comes first, so its version wins over what deps.json files list
        PackageScan.AddLoaded(packages, assemblies, PackageScan.RuntimeDirectory, AppContext.BaseDirectory, folders);
        PackageScan.AddRuntime(packages, assemblies);
        foreach (var depsFile in Directory.EnumerateFiles(AppContext.BaseDirectory, "*.deps.json"))
        {
            PackageScan.AddDeps(packages, depsFile, "platform", null);
        }
        foreach (var module in installed)
        {
            var version = module.Version.ToString();
            // the module's own assemblies are published as NuGet packages with the module's version
            foreach (var suffix in new[] { "Core", "Data" })
            {
                packages.Add($"{module.Id}.{suffix}", version, module.Id, "module");
            }
            var bin = string.IsNullOrEmpty(module.FullPhysicalPath) ? null : Path.Combine(module.FullPhysicalPath, "bin");
            if (bin is null || !Directory.Exists(bin))
            {
                continue;
            }
            foreach (var depsFile in Directory.EnumerateFiles(bin, "*.deps.json"))
            {
                PackageScan.AddDeps(packages, depsFile, module.Id, version);
            }
            // a module packaged without deps.json still ships its libraries
            PackageScan.AddFiles(packages, bin, module.Id);
        }
        return Task.FromResult<object>(packages.ToFacts());
    }
}

/// <summary>API keys: age, last use, owner.</summary>
public class ApiKeyFactProvider(IServiceProvider services) : IFactProvider
{
    private const int MaxApiKeys = 1000;

    public string Area => "apiKeys";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        using var scope = services.CreateScope();
        var search = scope.ServiceProvider.GetRequiredService<IUserApiKeySearchService>();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var signInLog = scope.ServiceProvider.GetService<IUserSignInLogSearchService>();
        var keys = await search.SearchAsync(new UserApiKeySearchCriteria { Take = MaxApiKeys });
        var now = DateTime.UtcNow;
        var result = new List<object>();
        foreach (var key in keys.Results.Where(k => k.IsActive))
        {
            var owner = key.UserId is null ? null : await userManager.FindByIdAsync(key.UserId);
            var lastUseDays = await LastUseDaysAsync(signInLog, key.UserId, now);
            var ageDays = (long)(now - key.CreatedDate).TotalDays;
            var userName = key.UserName ?? owner?.UserName;
            result.Add(new Dictionary<string, object>
            {
                ["id"] = key.Id,
                ["name"] = $"{userName} key",
                ["userName"] = userName,
                ["ageDays"] = ageDays,
                ["daysSinceLastUse"] = lastUseDays ?? ageDays,
                ["ownerIsAdministrator"] = owner?.IsAdministrator ?? false,
            });
        }
        return result;
    }

    private static async Task<long?> LastUseDaysAsync(IUserSignInLogSearchService signInLog, string userId, DateTime now)
    {
        if (signInLog is null || userId is null)
        {
            return null;
        }
        var last = await signInLog.SearchAsync(new UserSignInLogSearchCriteria { UserId = userId, Succeeded = true, SignInTypes = ["ApiKey"], Take = 1 });
        var lastEntry = last.Results.FirstOrDefault();
        return lastEntry is null ? null : (long)(now - lastEntry.CreatedDate).TotalDays;
    }
}

/// <summary>Sign-in activity of the last 7 days.</summary>
public class SignInFactProvider(IServiceProvider services) : IFactProvider
{
    private const int WindowDays = 7;

    public string Area => "signIns";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        using var scope = services.CreateScope();
        var search = scope.ServiceProvider.GetService<IUserSignInLogSearchService>();
        if (search is null)
        {
            return new Dictionary<string, object> { ["available"] = false };
        }
        var since = DateTime.UtcNow.AddDays(-WindowDays);
        var failed = await search.SearchAsync(new UserSignInLogSearchCriteria { Succeeded = false, StartDate = since, Take = 0 });
        var succeeded = await search.SearchAsync(new UserSignInLogSearchCriteria { Succeeded = true, StartDate = since, Take = 0 });
        return new Dictionary<string, object>
        {
            ["available"] = true,
            ["failed"] = (long)failed.TotalCount,
            ["succeeded"] = (long)succeeded.TotalCount,
        };
    }
}

/// <summary>Self-probe of public endpoints on the installation's own address.</summary>
public class EndpointFactProvider(IServer server, IConfiguration configuration, IHttpClientFactory httpClientFactory) : IFactProvider
{
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);

    public string Area => "endpoints";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var baseUrl = configuration["SecurityPosture:SelfUrl"]
            ?? server.Features.Get<IServerAddressesFeature>()?.Addresses.FirstOrDefault()?.Replace("://+", "://localhost").Replace("://*", "://localhost").Replace("://[::]", "://localhost").Replace("://0.0.0.0", "://localhost");
        var result = new Dictionary<string, object>();
        foreach (var (name, path) in new[] { ("docs", "/docs/index.html"), ("graphQLPlayground", "/ui/playground"), ("health", "/health") })
        {
            result[name] = await ProbeAsync(baseUrl, path, cancellationToken);
        }
        return result;
    }

    private async Task<object> ProbeAsync(string baseUrl, string path, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(baseUrl))
        {
            return new Dictionary<string, object> { ["status"] = 0L, ["probed"] = false };
        }
        try
        {
            using var client = httpClientFactory.CreateClient("SecurityPosture.Probe");
            client.Timeout = ProbeTimeout;
            using var response = await client.GetAsync(baseUrl.TrimEnd('/') + path, cancellationToken);
            return new Dictionary<string, object> { ["status"] = (long)(int)response.StatusCode, ["probed"] = true };
        }
        catch
        {
            return new Dictionary<string, object> { ["status"] = 0L, ["probed"] = false };
        }
    }
}

/// <summary>OAuth self-registration and data protection, from configuration.</summary>
public class OAuthFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "oauth";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var cimd = configuration.GetSection("Authorization:ClientRegistration:ClientIdMetadataDocuments");
        var hosts = cimd.GetSection("AllowedHosts").GetChildren().Select(c => (object)c.Value).Where(v => v is not null).ToList();
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["clientIdMetadataDocuments"] = new Dictionary<string, object>
            {
                ["enabled"] = !bool.TryParse(cimd["Enabled"], out var e) || e,
                ["allowedHosts"] = hosts,
            },
            ["dynamicRegistration"] = bool.TryParse(configuration["Authorization:ClientRegistration:DynamicRegistration:Enabled"], out var d) && d,
        });
    }
}

/// <summary>
/// OAuth applications registered in OpenIddict: grant types and PKCE. The platform signs a client_credentials
/// token in with the Administrator role, so such an application has administrator rights.
/// </summary>
public class OAuthAppFactProvider(IServiceProvider services) : IFactProvider
{
    public string Area => "oauthApps";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        using var scope = services.CreateScope();
        var manager = scope.ServiceProvider.GetService<OpenIddict.Abstractions.IOpenIddictApplicationManager>();
        var apps = new List<object>();
        if (manager is null)
        {
            return apps;
        }
        await foreach (var app in manager.ListAsync(count: 1000, offset: null, cancellationToken))
        {
            var permissions = await manager.GetPermissionsAsync(app, cancellationToken);
            var requirements = await manager.GetRequirementsAsync(app, cancellationToken);
            var grantTypes = permissions.Where(p => p.StartsWith(OpenIddict.Abstractions.OpenIddictConstants.Permissions.Prefixes.GrantType, StringComparison.Ordinal))
                .Select(p => (object)p[OpenIddict.Abstractions.OpenIddictConstants.Permissions.Prefixes.GrantType.Length..]).ToList();
            apps.Add(new Dictionary<string, object>
            {
                ["id"] = await manager.GetClientIdAsync(app, cancellationToken),
                ["name"] = await manager.GetDisplayNameAsync(app, cancellationToken) ?? await manager.GetClientIdAsync(app, cancellationToken),
                ["grantTypes"] = grantTypes,
                ["isAdministrator"] = grantTypes.Contains("client_credentials"),
                ["requirePkce"] = requirements.Contains(OpenIddict.Abstractions.OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange),
                ["clientType"] = await manager.GetClientTypeAsync(app, cancellationToken),
            });
        }
        return apps;
    }
}

/// <summary>Data protection capabilities of this platform version.</summary>
public class DataFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "data";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            // SecureString settings are stored as plain text up to platform 3.1107.
            ["secureSettingsEncrypted"] = false,
            ["dataProtectionKeysShared"] = !string.IsNullOrEmpty(configuration.GetConnectionString("RedisConnectionString")),
        });
    }
}

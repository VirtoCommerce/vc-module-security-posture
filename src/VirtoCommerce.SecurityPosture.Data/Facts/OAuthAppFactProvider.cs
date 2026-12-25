using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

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

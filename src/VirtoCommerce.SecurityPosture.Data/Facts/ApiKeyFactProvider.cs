using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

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
        var keys = await search.SearchAsync(new UserApiKeySearchCriteria { Take = MaxApiKeys });
        var now = DateTime.UtcNow;
        var result = new List<object>();
        foreach (var key in keys.Results.Where(k => k.IsActive))
        {
            var owner = key.UserId is null ? null : await userManager.FindByIdAsync(key.UserId);
            var ageDays = (long)(now - key.CreatedDate).TotalDays;
            var userName = key.UserName ?? owner?.UserName;
            result.Add(new Dictionary<string, object>
            {
                ["id"] = key.Id,
                ["name"] = $"{userName} key",
                ["userName"] = userName,
                ["ageDays"] = ageDays,
                // Stable 14 keeps no sign-in log, so the last use is unknown: the key counts as unused since it was made
                ["daysSinceLastUse"] = ageDays,
                ["ownerIsAdministrator"] = owner?.IsAdministrator ?? false,
            });
        }
        return result;
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.Platform.Core.Security.SignInLog;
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

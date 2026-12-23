using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Security.SignInLog;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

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

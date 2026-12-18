using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Facts;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Role counts for the home's second-person stage; the same numbers the VC-IAM-010 and VC-IAM-011 rules check.</summary>
public class SetupStatusService(IServiceScopeFactory scopeFactory) : ISetupStatusService
{
    public async Task<SecurityRoleCounts> GetRoleCountsAsync()
    {
        using var scope = scopeFactory.CreateScope();
        var holders = await SecurityRoleCounter.CollectHoldersAsync(scope.ServiceProvider.GetRequiredService<IUserSearchService>());
        return await SecurityRoleCounter.CountAsync(scope.ServiceProvider.GetRequiredService<RoleManager<Role>>(), holders);
    }
}

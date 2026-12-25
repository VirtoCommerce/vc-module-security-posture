using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

/// <summary>Expires risk acceptances and stale change requests, expires guard requests and ended access; trims history past retention.</summary>
public class MaintenanceJob(IRiskAcceptanceService risks, IGuardService guard, SecurityPostureDbContext db, ISettingsManager settings) : IBackgroundJobHandler<MaintenancePayload>
{
    public async Task Execute(MaintenancePayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        await risks.ExpireDueAsync();
        await guard.ExpireAsync();
        var days = await settings.GetValueAsync<int>(ModuleConstants.Settings.General.RetentionDays);
        var cutoff = DateTime.UtcNow.AddDays(-Math.Max(days, 30));
        await db.Assessments.Where(x => x.CreatedDate < cutoff).ExecuteDeleteAsync(cancellationToken);
        await db.UxEvents.Where(x => x.CreatedDate < cutoff).ExecuteDeleteAsync(cancellationToken);
    }
}

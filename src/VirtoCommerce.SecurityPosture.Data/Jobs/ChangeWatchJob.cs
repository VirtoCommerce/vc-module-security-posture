using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

/// <summary>Collects facts every few minutes and assesses only when they changed: catches changes the platform publishes no event for
/// (roles, API keys, OAuth apps, modules, configuration after a deployment).</summary>
public class ChangeWatchJob(
    IFactCollector collector,
    IAssessmentService assessments,
    IEmulatorService emulator,
    SecurityPostureDbContext db,
    ISettingsManager settings,
    ILogger<ChangeWatchJob> logger) : IBackgroundJobHandler<ChangeWatchPayload>
{
    // the job ticks every minute: a tick a few seconds early still counts as due
    private static readonly TimeSpan TickTolerance = TimeSpan.FromSeconds(5);
    private static long _lastRunTicks;

    public async Task Execute(ChangeWatchPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
        {
            return;
        }
        // the job ticks every minute; the setting decides how often facts are actually compared
        var minutes = Math.Max(1, await settings.GetValueAsync<int>(ModuleConstants.Settings.General.ChangeWatchMinutes));
        var now = DateTime.UtcNow.Ticks;
        if (now - Interlocked.Read(ref _lastRunTicks) < TimeSpan.FromMinutes(minutes).Ticks - TickTolerance.Ticks)
        {
            return;
        }
        Interlocked.Exchange(ref _lastRunTicks, now);
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var facts = await collector.CollectAsync(scenarioId, cancellationToken);
        var hash = collector.Hash(facts);
        var last = await db.Assessments.AsNoTracking().Where(x => x.ScenarioId == scenarioId && x.FactsHash != null)
            .OrderByDescending(x => x.CreatedDate).Select(x => x.FactsHash).FirstOrDefaultAsync(cancellationToken);
        if (last == hash)
        {
            return;
        }
        logger.LogInformation("Security Posture: installation facts changed, assessing");
        await assessments.RunAsync(AssessmentTriggers.Change, $"facts:{hash}", "Security Posture", cancellationToken);
    }
}

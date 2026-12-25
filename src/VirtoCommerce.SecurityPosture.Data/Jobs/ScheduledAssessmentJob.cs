using System;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

/// <summary>Daily assessment of the default profile.</summary>
public class ScheduledAssessmentJob(IAssessmentService assessments, ISettingsManager settings) : IBackgroundJobHandler<ScheduledAssessmentPayload>
{
    public async Task Execute(ScheduledAssessmentPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
        {
            return;
        }
        await assessments.RunAsync(AssessmentTriggers.Schedule, $"schedule:{DateTime.UtcNow:yyyy-MM-dd}", "Security Posture", cancellationToken);
    }
}

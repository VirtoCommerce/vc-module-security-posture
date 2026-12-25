using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>In Observe: what the guard recorded in the last week and what Protect would have stopped.</summary>
public class WeeklyDigestJob(ISecurityNotifier notifier, ISecurityPostureClock clock) : IBackgroundJobHandler<WeeklyDigestPayload>
{
    public Task Execute(WeeklyDigestPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default) =>
        notifier.SendWeeklyDigestAsync(clock.UtcNow);
}

using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>New Medium findings and, in Protect, what the guard stopped and let through in the last day.</summary>
public class DailyDigestJob(ISecurityNotifier notifier, ISecurityPostureClock clock) : IBackgroundJobHandler<DailyDigestPayload>
{
    public Task Execute(DailyDigestPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default) =>
        notifier.SendDailyDigestAsync(clock.UtcNow);
}

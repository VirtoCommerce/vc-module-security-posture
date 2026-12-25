using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Data.Compat;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

public class FeedCheckJob(IRuleSourceService sources, ISettingsManager settings) : IBackgroundJobHandler<FeedCheckPayload>
{
    public async Task Execute(FeedCheckPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.Rules.FeedCheckEnabled))
        {
            return;
        }
        await sources.CheckAllAsync(cancellationToken);
    }
}

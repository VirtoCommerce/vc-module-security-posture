using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IRuleSourceService
{
    Task<IList<RuleSource>> GetSourcesAsync();
    Task<RuleSource> SaveSourceAsync(RuleSource source, string actor);
    Task DeleteSourceAsync(string id);
    /// <summary>Downloads, verifies and stages new pack versions, and refreshes advisories.</summary>
    Task<RuleSource> CheckAsync(string sourceId, CancellationToken cancellationToken = default);
    Task CheckAllAsync(CancellationToken cancellationToken = default);
    Task<IList<RulePackVersion>> GetPackVersionsAsync(bool includeContent = false);
    Task<RulePackVersion> GetPackVersionAsync(string id);
    Task<RulePackVersion> ActivateAsync(string versionId, string actor);
    Task<RulePackVersion> DismissAsync(string versionId, string actor, string reason);
    Task<RulePackVersion> SaveCustomRuleAsync(Control control, string actor);
    Task<IList<Advisory>> GetAdvisoriesAsync();
    Task EnsureBuiltinAsync();
}

using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IAssessmentService
{
    Task<Assessment> RunAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken = default);
    Task<Assessment> GetAsync(string id, bool withResults);
    Task<GenericSearchResult<Assessment>> SearchAsync(AssessmentSearchCriteria criteria);
    Task<AssessmentComparison> CompareAsync(string fromId, string toId);
}

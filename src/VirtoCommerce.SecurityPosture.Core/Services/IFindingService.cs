using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IFindingService
{
    Task<GenericSearchResult<Finding>> SearchAsync(FindingSearchCriteria criteria);
    Task<FindingDetails> GetDetailsAsync(string id);
    Task<Finding> MarkFalsePositiveAsync(string id, string comment, string actor);
    Task<Finding> ReopenAsync(string id, string comment, string actor);
    Task AddEventAsync(FindingEvent findingEvent);
    Task<int> ImportAsync(IList<Finding> findings, string actor);
}

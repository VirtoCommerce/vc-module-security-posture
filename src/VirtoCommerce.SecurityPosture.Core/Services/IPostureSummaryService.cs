using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IPostureSummaryService
{
    Task<PostureSummary> GetSummaryAsync();
    Task<IList<FrameworkCoverage>> GetCoverageAsync();
    int GetPoints(Severity severity);
}

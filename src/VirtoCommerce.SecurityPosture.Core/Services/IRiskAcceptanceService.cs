using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IRiskAcceptanceService
{
    Task<RiskAcceptance> RequestAsync(RiskAcceptanceRequest request, string requester);
    Task<RiskAcceptance> ApproveAsync(string id, string approver, string comment);
    Task<RiskAcceptance> RejectAsync(string id, string approver, string comment);
    Task<RiskAcceptance> RevokeAsync(string id, string actor);
    Task<RiskAcceptance> GetAsync(string id);
    Task<GenericSearchResult<RiskAcceptance>> SearchAsync(RiskAcceptanceSearchCriteria criteria);
    Task<int> ExpireDueAsync();
}

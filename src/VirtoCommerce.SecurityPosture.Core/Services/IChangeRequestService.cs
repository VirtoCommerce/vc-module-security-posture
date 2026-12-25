using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IChangeRequestService
{
    Task<ChangeRequest> ProposeAsync(ChangeProposal proposal, string requester, string via);
    Task<ChangeRequest> PreviewAsync(string findingId);
    Task<ChangeRequest> ApproveAsync(string id, string approver, string comment);
    Task<ChangeRequest> RejectAsync(string id, string approver, string comment);
    Task<ChangeRequest> RollbackAsync(string id, string actor);
    Task<ChangeRequest> GetAsync(string id);
    Task<GenericSearchResult<ChangeRequest>> SearchAsync(ChangeRequestSearchCriteria criteria);
}

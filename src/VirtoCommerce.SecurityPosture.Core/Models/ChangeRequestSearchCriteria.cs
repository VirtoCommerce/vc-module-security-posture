using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class ChangeRequestSearchCriteria : SearchCriteriaBase
{
    public IList<ChangeState> States { get; set; }
    public string FindingId { get; set; }
}

using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RiskAcceptanceSearchCriteria : SearchCriteriaBase
{
    public IList<RiskAcceptanceState> States { get; set; }
    public string FindingId { get; set; }
    public int? ExpiringInDays { get; set; }
}

using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class GuardRequestSearchCriteria
{
    public IList<GuardRequestState> States { get; set; }
    public string RequestedBy { get; set; }
    public int Skip { get; set; }
    public int Take { get; set; } = 50;
}

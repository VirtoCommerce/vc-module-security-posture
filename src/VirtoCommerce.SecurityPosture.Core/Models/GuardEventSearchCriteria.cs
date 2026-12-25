using System;
using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class GuardEventSearchCriteria
{
    public string Keyword { get; set; }
    public IList<GuardAction> Actions { get; set; }
    public string Operation { get; set; }
    public DateTime? Since { get; set; }
    public int Skip { get; set; }
    public int Take { get; set; } = 50;
}

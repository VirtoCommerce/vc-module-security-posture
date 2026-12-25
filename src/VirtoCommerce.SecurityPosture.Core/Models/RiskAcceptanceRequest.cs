using System;
using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RiskAcceptanceRequest
{
    public string FindingId { get; set; }

    /// <summary>
    /// Other findings of the same control to accept with the same reason and end date, such as four OAuth applications
    /// with the same problem. Each gets its own risk acceptance; all are created or none.
    /// </summary>
    public IList<string> AlsoFindingIds { get; set; } = [];

    public string Reason { get; set; }
    public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
}

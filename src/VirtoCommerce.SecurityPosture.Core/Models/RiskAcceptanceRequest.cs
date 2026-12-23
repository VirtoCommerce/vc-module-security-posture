using System;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RiskAcceptanceRequest
{
    public string FindingId { get; set; }
    public string Reason { get; set; }
    public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
}

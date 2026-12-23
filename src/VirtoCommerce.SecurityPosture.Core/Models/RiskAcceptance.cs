using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RiskAcceptance : AuditableEntity
{
    public string FindingId { get; set; }
    public string ControlId { get; set; }
    public string FindingTitle { get; set; }
    public Severity Severity { get; set; }
    public string Reason { get; set; }
    public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
    public RiskAcceptanceState State { get; set; }
    public string RequestedBy { get; set; }
    public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
}

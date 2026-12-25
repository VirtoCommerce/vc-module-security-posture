using System;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class PostureAction
{
    public string FindingId { get; set; }
    public string ControlId { get; set; }
    public string Title { get; set; }
    public Severity Severity { get; set; }
    public string AssetName { get; set; }
    public int Points { get; set; }
    public RemediationKind RemediationKind { get; set; }
    public FindingState State { get; set; }
    public DateTime? DueDate { get; set; }
    public bool Regressed { get; set; }
    public bool PastDue { get; set; }
}

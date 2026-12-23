using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class FindingDetails
{
    public Finding Finding { get; set; }
    public Control Control { get; set; }
    public IList<FindingEvent> Events { get; set; } = [];
    public IList<ChangeRequest> Changes { get; set; } = [];
    public IList<RiskAcceptance> RiskAcceptances { get; set; } = [];
    public IList<Advisory> Advisories { get; set; } = [];
    public int Points { get; set; }
    public bool CanAutoFix { get; set; }
}

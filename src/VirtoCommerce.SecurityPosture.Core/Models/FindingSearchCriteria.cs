using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class FindingSearchCriteria : SearchCriteriaBase
{
    public IList<FindingState> States { get; set; }
    public IList<Severity> Severities { get; set; }
    public IList<string> Categories { get; set; }
    public string ControlId { get; set; }
    public string AssetType { get; set; }
    public string Framework { get; set; }
    /// <summary>Open, InProgress, FixProposed, Fixed, Regressed.</summary>
    public bool? OnlyOpen { get; set; }
    public bool? PastDue { get; set; }
    public string ScenarioId { get; set; }
}

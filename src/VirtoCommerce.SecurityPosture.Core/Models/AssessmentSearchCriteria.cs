using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class AssessmentSearchCriteria : SearchCriteriaBase
{
    public string Trigger { get; set; }
    public string ScenarioId { get; set; }
    /// <summary>Skipped runs only say the facts did not change; the history leaves them out unless asked.</summary>
    public bool IncludeSkipped { get; set; }
}

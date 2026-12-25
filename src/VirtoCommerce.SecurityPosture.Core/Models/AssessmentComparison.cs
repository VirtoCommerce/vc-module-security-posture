using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class AssessmentComparison
{
    public Assessment From { get; set; }
    public Assessment To { get; set; }
    public IList<CheckResult> NewlyFailing { get; set; } = [];
    public IList<CheckResult> NewlyPassing { get; set; } = [];
    public int ScoreChange { get; set; }
}

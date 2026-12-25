using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class PostureSummary
{
    public int Score { get; set; }
    public int ScoreDelta { get; set; }
    public int Target { get; set; } = 85;
    public string Environment { get; set; }
    public string ScenarioId { get; set; }
    public Assessment LastAssessment { get; set; }
    public IDictionary<string, int> OpenBySeverity { get; set; } = new Dictionary<string, int>();
    public int OpenTotal { get; set; }
    public int Regressed { get; set; }
    public int PastDue { get; set; }
    public double? MeanHoursToResolve { get; set; }
    public int ControlsPassing { get; set; }
    public int ControlsEvaluated { get; set; }
    /// <summary>How the score is made and what holds it back; null before the first assessment.</summary>
    public ScoreBreakdown ScoreBreakdown { get; set; }
    public IList<CategoryScore> Categories { get; set; } = [];
    public IList<PostureAction> TopActions { get; set; } = [];
    public IList<TrendPoint> Trend { get; set; } = [];
    public int PendingChanges { get; set; }
    public int PendingRiskAcceptances { get; set; }
    public int ExpiringExceptions { get; set; }
    public int RuleUpdatesWaiting { get; set; }
    public IList<FrameworkCoverage> Frameworks { get; set; } = [];
}

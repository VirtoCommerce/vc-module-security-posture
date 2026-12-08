using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class FindingSearchCriteria : SearchCriteriaBase
{
    public IList<FindingState> States { get; set; }
    public IList<Severity> Severities { get; set; }
    public IList<string> Categories { get; set; }
    public string ControlId { get; set; }
    public string OwnerId { get; set; }
    public string AssetType { get; set; }
    public string Framework { get; set; }
    /// <summary>Open, InProgress, FixProposed, Fixed, Regressed.</summary>
    public bool? OnlyOpen { get; set; }
    public bool? PastDue { get; set; }
    public string ScenarioId { get; set; }
}

public class AssessmentSearchCriteria : SearchCriteriaBase
{
    public string Trigger { get; set; }
    public string ScenarioId { get; set; }
    /// <summary>Skipped runs only say the facts did not change; the history leaves them out unless asked.</summary>
    public bool IncludeSkipped { get; set; }
}

public class ChangeRequestSearchCriteria : SearchCriteriaBase
{
    public IList<ChangeState> States { get; set; }
    public string FindingId { get; set; }
}

public class RiskAcceptanceSearchCriteria : SearchCriteriaBase
{
    public IList<RiskAcceptanceState> States { get; set; }
    public string FindingId { get; set; }
    public int? ExpiringInDays { get; set; }
}

// Concrete search results: the generic GenericSearchResult<T> gets a schema name Swagger cannot validate.
public class AssessmentSearchResult : GenericSearchResult<Assessment>
{
}

public class FindingSearchResult : GenericSearchResult<Finding>
{
}

public class ChangeRequestSearchResult : GenericSearchResult<ChangeRequest>
{
}

public class RiskAcceptanceSearchResult : GenericSearchResult<RiskAcceptance>
{
}

public class RuleTestRequest
{
    public string Cel { get; set; }
    public string Asset { get; set; }
}

public class EvidenceRequest
{
    public string Framework { get; set; }
    public DateTime? From { get; set; }
    public DateTime? To { get; set; }
}

public class CategoryScore
{
    public string Category { get; set; }
    public int Score { get; set; }
    public int Open { get; set; }
    public int Critical { get; set; }
    public int PointsToGain { get; set; }
    public int Controls { get; set; }
    public int Passing { get; set; }
}

public class TrendPoint
{
    public DateTime Date { get; set; }
    public int Score { get; set; }
}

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
    public string OwnerName { get; set; }
    public bool Regressed { get; set; }
    public bool PastDue { get; set; }
}

public class PostureSummary
{
    /// <summary>The "Preview features" setting: the screens show what is still being shaped.</summary>
    public bool PreviewFeatures { get; set; }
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
    public IList<CategoryScore> Categories { get; set; } = [];
    public IList<PostureAction> TopActions { get; set; } = [];
    public IList<TrendPoint> Trend { get; set; } = [];
    public int PendingChanges { get; set; }
    public int PendingRiskAcceptances { get; set; }
    public int ExpiringExceptions { get; set; }
    public int RuleUpdatesWaiting { get; set; }
    public IList<FrameworkCoverage> Frameworks { get; set; } = [];
}

public class FrameworkCoverage
{
    public string Framework { get; set; }
    public string Title { get; set; }
    public int Requirements { get; set; }
    public int Passing { get; set; }
    public int Failing { get; set; }
    public int Accepted { get; set; }
    public bool Verified { get; set; }
    public IList<RequirementCoverage> Items { get; set; } = [];
}

public class RequirementCoverage
{
    public string Ref { get; set; }
    public IList<string> ControlIds { get; set; } = [];
    public string Status { get; set; }
}

public class AssessmentComparison
{
    public Assessment From { get; set; }
    public Assessment To { get; set; }
    public IList<CheckResult> NewlyFailing { get; set; } = [];
    public IList<CheckResult> NewlyPassing { get; set; } = [];
    public int ScoreChange { get; set; }
}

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

public class ChangeProposal
{
    public string FindingId { get; set; }
    public string Reason { get; set; }
}

public class RiskAcceptanceRequest
{
    public string FindingId { get; set; }
    public string Reason { get; set; }
    public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
}

public class AssignRequest
{
    public string OwnerId { get; set; }
    public string OwnerName { get; set; }
    public DateTime? DueDate { get; set; }
    public string Comment { get; set; }
}

public class DecisionRequest
{
    public string Comment { get; set; }
}

public class EmulatorScenario
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public IList<string> Tasks { get; set; } = [];
    public string Persona { get; set; }
    public IDictionary<string, object> Baseline { get; set; }
    public IDictionary<string, object> Facts { get; set; } = new Dictionary<string, object>();
    public IList<EmulatorStep> Steps { get; set; } = [];
}

public class EmulatorStep
{
    public string TaskId { get; set; }
    public string Title { get; set; }
    public IList<string> UiPath { get; set; } = [];
    public IList<string> McpPath { get; set; } = [];
    public string Prompt { get; set; }
}

public class TaskMetric
{
    public string TaskId { get; set; }
    public string Iteration { get; set; }
    public string Device { get; set; }
    public string Channel { get; set; }
    public int Runs { get; set; }
    public double AverageClicks { get; set; }
    public double AverageSeconds { get; set; }
    public int Budget { get; set; }
}

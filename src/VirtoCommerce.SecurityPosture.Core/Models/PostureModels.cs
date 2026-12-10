using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class Assessment : AuditableEntity
{
    public string ProfileId { get; set; }
    public string Trigger { get; set; }
    public string TriggerKey { get; set; }
    public string ScenarioId { get; set; }
    public AssessmentState State { get; set; }
    public DateTime? StartedDate { get; set; }
    public DateTime? CompletedDate { get; set; }
    public int Score { get; set; }
    public IDictionary<string, int> ScoreByCategory { get; set; } = new Dictionary<string, int>();
    public int Passed { get; set; }
    public int Failed { get; set; }
    public int Errors { get; set; }
    public int NotApplicable { get; set; }
    public int OpenedFindings { get; set; }
    public int ResolvedFindings { get; set; }
    public int RegressedFindings { get; set; }
    public string FactsHash { get; set; }
    public string Error { get; set; }
    public IList<CheckResult> Results { get; set; } = [];
}

public class CheckResult
{
    public string ControlId { get; set; }
    public string AssetType { get; set; }
    public string AssetKey { get; set; }
    public string AssetName { get; set; }
    public CheckOutcome Outcome { get; set; }
    public string Detail { get; set; }
    public IDictionary<string, object> Evidence { get; set; } = new Dictionary<string, object>();
}

public class Finding : AuditableEntity
{
    /// <summary>controlId|assetType|assetKey: stable across assessments.</summary>
    public string Fingerprint { get; set; }
    public string ControlId { get; set; }
    public string Title { get; set; }
    public string Category { get; set; }
    public Severity Severity { get; set; }
    public string AssetType { get; set; }
    public string AssetKey { get; set; }
    public string AssetName { get; set; }
    public FindingState State { get; set; }
    public string OwnerId { get; set; }
    public string OwnerName { get; set; }
    public DateTime? DueDate { get; set; }
    public DateTime FirstSeenDate { get; set; }
    public DateTime LastSeenDate { get; set; }
    public DateTime? ResolvedDate { get; set; }
    public string LastAssessmentId { get; set; }
    public RemediationKind RemediationKind { get; set; }
    public string Detail { get; set; }
    public IDictionary<string, object> Evidence { get; set; } = new Dictionary<string, object>();
    public IList<FrameworkRef> Frameworks { get; set; } = [];
    public IList<string> AdvisoryIds { get; set; } = [];
    public bool Exploited { get; set; }
    public string ExternalKey { get; set; }
    public string ExternalUrl { get; set; }
    public string ScenarioId { get; set; }
    public int RegressionCount { get; set; }

    // Fixed stays open until a later assessment confirms the fix.
    private static readonly FrozenSet<FindingState> _openStates =
    [
        FindingState.Open, FindingState.InProgress, FindingState.FixProposed, FindingState.Fixed, FindingState.Regressed,
    ];

    public bool IsOpen => _openStates.Contains(State);

    public bool IsPastDue => IsOpen && DueDate.HasValue && DueDate.Value < DateTime.UtcNow;
}

public class FindingEvent : Entity
{
    public string FindingId { get; set; }
    public string Type { get; set; }
    public FindingState? FromState { get; set; }
    public FindingState? ToState { get; set; }
    public string Actor { get; set; }
    public ActorType ActorType { get; set; }
    public string Client { get; set; }
    public string Comment { get; set; }
    public DateTime CreatedDate { get; set; }
}

public class ChangeRequest : AuditableEntity
{
    public string Number { get; set; }
    public string FindingId { get; set; }
    public string ControlId { get; set; }
    public string Title { get; set; }
    public string ActionType { get; set; }
    public string TargetName { get; set; }
    public string TargetObjectType { get; set; }
    public string TargetObjectId { get; set; }
    public string BeforeValue { get; set; }
    public string AfterValue { get; set; }
    public string BlastRadius { get; set; }
    public string Risk { get; set; }
    public int ScoreGain { get; set; }
    public ChangeState State { get; set; }
    public string RequestedBy { get; set; }
    public string RequestedVia { get; set; }
    public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public DateTime? AppliedDate { get; set; }
    public string Reason { get; set; }
    public string Error { get; set; }
    public string IdempotencyKey { get; set; }
}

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

public class RuleSource : AuditableEntity
{
    public string Name { get; set; }
    public RuleSourceKind Kind { get; set; }
    /// <summary>Folder, URL, or owner/repo for GitHub.</summary>
    public string Location { get; set; }
    public string Path { get; set; }
    public string Ref { get; set; }
    public bool HasToken { get; set; }
    /// <summary>Write-only: set to change the token; never returned.</summary>
    public string Token { get; set; }
    public bool Enabled { get; set; } = true;
    public bool AutoActivate { get; set; }
    public int Priority { get; set; }
    public bool IsSystem { get; set; }
    public DateTime? LastCheckedDate { get; set; }
    public string LastStatus { get; set; }
    public bool LastCheckSucceeded { get; set; }
    /// <summary>Read-only: who last saved the source's settings. That person can't activate the packs it brings in.</summary>
    public string ConfiguredBy { get; set; }
}

public class RulePackVersion : AuditableEntity
{
    public string SourceId { get; set; }
    public string SourceName { get; set; }
    public string PackId { get; set; }
    public string Version { get; set; }
    public string Title { get; set; }
    public string Publisher { get; set; }
    public string Sha256 { get; set; }
    public RulePackState State { get; set; }
    public int ControlCount { get; set; }
    public string Content { get; set; }
    public PackDiff Diff { get; set; }
    public DateTime? ActivatedDate { get; set; }
    public string ActivatedBy { get; set; }
    public string RejectReason { get; set; }
}

public class PackDiff
{
    public IList<string> Added { get; set; } = [];
    public IList<string> Changed { get; set; } = [];
    /// <summary>Per changed control, what differs: "VC-SES-001: title". A list, since the platform camel-cases dictionary keys.</summary>
    public IList<string> ChangeNotes { get; set; } = [];
    public IList<string> Removed { get; set; } = [];
    /// <summary>VC- controls in an organization pack: they never run, the built-in ones keep running instead.</summary>
    public IList<string> Ignored { get; set; } = [];
    public int FindingsToOpen { get; set; }
    public int FindingsToClose { get; set; }
    public int ScoreBefore { get; set; }
    public int ScoreAfter { get; set; }
    public string PreviousVersion { get; set; }
}

public class Advisory : Entity
{
    /// <summary>The advisory id people know (GHSA-…, CVE-…); stored rows add package and range after "|".</summary>
    public static string DisplayId(string id) => id?.Split('|')[0];

    public string SourceId { get; set; }
    public string Summary { get; set; }
    public string Details { get; set; }
    public Severity Severity { get; set; }
    public string PackageName { get; set; }
    public string Introduced { get; set; }
    public string Fixed { get; set; }
    /// <summary>
    /// Computed, not stored: where an open range (no fixed release) of a Virto advisory ends. A VCSA has one range per
    /// release line, so a line without a fix ends where the same advisory's next line starts.
    /// </summary>
    public string LineEnd { get; set; }
    public IList<string> Aliases { get; set; } = [];
    public bool Exploited { get; set; }
    public DateTime? PublishedDate { get; set; }
    public string Url { get; set; }
}

public class ProfileOverride
{
    public string ControlId { get; set; }
    public bool? Enabled { get; set; }
    public string Severity { get; set; }
    public IDictionary<string, object> Parameters { get; set; } = new Dictionary<string, object>();
    public string Reason { get; set; }
}

public class Profile : AuditableEntity
{
    public string Name { get; set; }
    public bool IsDefault { get; set; }
    public IList<ProfileOverride> Overrides { get; set; } = [];
    public const int DefaultCriticalSlaDays = 7;
    public const int DefaultHighSlaDays = 30;
    public const int DefaultMediumSlaDays = 90;
    public const int DefaultLowSlaDays = 180;

    public IDictionary<string, int> SlaDays { get; set; } = new Dictionary<string, int>
    {
        ["Critical"] = DefaultCriticalSlaDays,
        ["High"] = DefaultHighSlaDays,
        ["Medium"] = DefaultMediumSlaDays,
        ["Low"] = DefaultLowSlaDays,
    };
}

public class EvidencePack : AuditableEntity
{
    public string Framework { get; set; }
    public DateTime PeriodFrom { get; set; }
    public DateTime PeriodTo { get; set; }
    public string Sha256 { get; set; }
    public string PreviousSha256 { get; set; }
    public int ControlCount { get; set; }
    public int PassingControls { get; set; }
    public int Findings { get; set; }
    public int Exceptions { get; set; }
    public string Content { get; set; }
}

public class UxEvent : Entity
{
    public string SessionId { get; set; }
    public string UserName { get; set; }
    public string Persona { get; set; }
    public string TaskId { get; set; }
    public string Iteration { get; set; }
    public string ScenarioId { get; set; }
    public string Device { get; set; }
    public string Channel { get; set; }
    /// <summary>task-start, click, view, task-end, tool-call, prompt.</summary>
    public string Type { get; set; }
    public string Target { get; set; }
    public DateTime CreatedDate { get; set; }
}

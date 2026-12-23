using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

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

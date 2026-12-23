using System;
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

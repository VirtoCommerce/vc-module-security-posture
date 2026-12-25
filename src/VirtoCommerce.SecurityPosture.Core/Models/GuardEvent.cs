using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Everything the guard decided, for the audit trail and the Guard screen.</summary>
public class GuardEvent : Entity
{
    public DateTime CreatedDate { get; set; }
    public string Operation { get; set; }
    public GuardAction Action { get; set; }
    public GuardMode Mode { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    public string Severity { get; set; }
    public string Actor { get; set; }
    public string Client { get; set; }
    public string IpAddress { get; set; }
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    public string Summary { get; set; }
    public string RequestId { get; set; }
    public string PermitId { get; set; }
    public bool AfterTheFact { get; set; }
    /// <summary>Why it was let through: "trusted client", "access GR-0012", "emergency access GR-0013".</summary>
    public string Reason { get; set; }
}

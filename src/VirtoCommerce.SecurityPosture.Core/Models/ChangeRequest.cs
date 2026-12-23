using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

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

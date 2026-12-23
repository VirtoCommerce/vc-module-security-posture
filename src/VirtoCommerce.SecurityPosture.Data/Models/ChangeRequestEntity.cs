using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class ChangeRequestEntity : AuditableEntity
{
    [StringLength(32)] public string Number { get; set; }
    [StringLength(128)] public string FindingId { get; set; }
    [StringLength(128)] public string ControlId { get; set; }
    [StringLength(512)] public string Title { get; set; }
    [StringLength(64)] public string ActionType { get; set; }
    [StringLength(256)] public string TargetName { get; set; }
    [StringLength(64)] public string TargetObjectType { get; set; }
    [StringLength(128)] public string TargetObjectId { get; set; }
    [StringLength(1024)] public string BeforeValue { get; set; }
    [StringLength(1024)] public string AfterValue { get; set; }
    [StringLength(1024)] public string BlastRadius { get; set; }
    [StringLength(2048)] public string Risk { get; set; }
    public int ScoreGain { get; set; }
    [StringLength(32)] public string State { get; set; }
    [StringLength(256)] public string RequestedBy { get; set; }
    [StringLength(256)] public string RequestedVia { get; set; }
    [StringLength(256)] public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public DateTime? AppliedDate { get; set; }
    [StringLength(2048)] public string Reason { get; set; }
    [StringLength(2048)] public string Error { get; set; }
    [StringLength(256)] public string IdempotencyKey { get; set; }

    public ChangeRequest ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Number = Number, FindingId = FindingId, ControlId = ControlId, Title = Title, ActionType = ActionType, TargetName = TargetName,
        TargetObjectType = TargetObjectType, TargetObjectId = TargetObjectId, BeforeValue = BeforeValue, AfterValue = AfterValue,
        BlastRadius = BlastRadius, Risk = Risk, ScoreGain = ScoreGain, State = Enum.Parse<ChangeState>(State),
        RequestedBy = RequestedBy, RequestedVia = RequestedVia, ApprovedBy = ApprovedBy, DecidedDate = DecidedDate,
        AppliedDate = AppliedDate, Reason = Reason, Error = Error, IdempotencyKey = IdempotencyKey,
    };

    public ChangeRequestEntity FromModel(ChangeRequest m)
    {
        Id = m.Id; CreatedBy = m.CreatedBy; CreatedDate = m.CreatedDate; ModifiedBy = m.ModifiedBy; ModifiedDate = m.ModifiedDate;
        Number = m.Number; FindingId = m.FindingId; ControlId = m.ControlId; Title = m.Title; ActionType = m.ActionType;
        TargetName = m.TargetName; TargetObjectType = m.TargetObjectType; TargetObjectId = m.TargetObjectId; BeforeValue = m.BeforeValue;
        AfterValue = m.AfterValue; BlastRadius = m.BlastRadius; Risk = m.Risk; ScoreGain = m.ScoreGain; State = m.State.ToString();
        RequestedBy = m.RequestedBy; RequestedVia = m.RequestedVia; ApprovedBy = m.ApprovedBy; DecidedDate = m.DecidedDate;
        AppliedDate = m.AppliedDate; Reason = m.Reason; Error = m.Error; IdempotencyKey = m.IdempotencyKey;
        return this;
    }
}

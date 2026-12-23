using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class RiskAcceptanceEntity : AuditableEntity
{
    [StringLength(128)] public string FindingId { get; set; }
    [StringLength(128)] public string ControlId { get; set; }
    [StringLength(512)] public string FindingTitle { get; set; }
    public int Severity { get; set; }
    [StringLength(2048)] public string Reason { get; set; }
    [StringLength(2048)] public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
    [StringLength(32)] public string State { get; set; }
    [StringLength(256)] public string RequestedBy { get; set; }
    [StringLength(256)] public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }

    public RiskAcceptance ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        FindingId = FindingId, ControlId = ControlId, FindingTitle = FindingTitle, Severity = (Severity)Severity, Reason = Reason,
        CompensatingControl = CompensatingControl, ExpiresDate = ExpiresDate, State = Enum.Parse<RiskAcceptanceState>(State),
        RequestedBy = RequestedBy, ApprovedBy = ApprovedBy, DecidedDate = DecidedDate,
    };

    public RiskAcceptanceEntity FromModel(RiskAcceptance m)
    {
        Id = m.Id; CreatedBy = m.CreatedBy; CreatedDate = m.CreatedDate; ModifiedBy = m.ModifiedBy; ModifiedDate = m.ModifiedDate;
        FindingId = m.FindingId; ControlId = m.ControlId; FindingTitle = m.FindingTitle; Severity = (int)m.Severity; Reason = m.Reason;
        CompensatingControl = m.CompensatingControl; ExpiresDate = m.ExpiresDate; State = m.State.ToString(); RequestedBy = m.RequestedBy;
        ApprovedBy = m.ApprovedBy; DecidedDate = m.DecidedDate;
        return this;
    }
}

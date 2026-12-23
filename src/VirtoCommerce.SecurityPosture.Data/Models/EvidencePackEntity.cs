using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class EvidencePackEntity : AuditableEntity
{
    [StringLength(64)] public string Framework { get; set; }
    public DateTime PeriodFrom { get; set; }
    public DateTime PeriodTo { get; set; }
    [StringLength(128)] public string Sha256 { get; set; }
    [StringLength(128)] public string PreviousSha256 { get; set; }
    public int ControlCount { get; set; }
    public int PassingControls { get; set; }
    public int Findings { get; set; }
    public int Exceptions { get; set; }
    public string Content { get; set; }

    public EvidencePack ToModel(bool includeContent) => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Framework = Framework, PeriodFrom = PeriodFrom, PeriodTo = PeriodTo, Sha256 = Sha256, PreviousSha256 = PreviousSha256,
        ControlCount = ControlCount, PassingControls = PassingControls, Findings = Findings, Exceptions = Exceptions,
        Content = includeContent ? Content : null,
    };
}

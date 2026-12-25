using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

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

using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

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

using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class RulePackVersionEntity : AuditableEntity
{
    [StringLength(128)] public string SourceId { get; set; }
    [StringLength(256)] public string SourceName { get; set; }
    [StringLength(128)] public string PackId { get; set; }
    [StringLength(64)] public string Version { get; set; }
    [StringLength(512)] public string Title { get; set; }
    [StringLength(256)] public string Publisher { get; set; }
    [StringLength(128)] public string Sha256 { get; set; }
    [StringLength(32)] public string State { get; set; }
    public int ControlCount { get; set; }
    public string Content { get; set; }
    public string DiffJson { get; set; }
    public DateTime? ActivatedDate { get; set; }
    [StringLength(256)] public string ActivatedBy { get; set; }
    [StringLength(2048)] public string RejectReason { get; set; }

    public RulePackVersion ToModel(bool includeContent) => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        SourceId = SourceId, SourceName = SourceName, PackId = PackId, Version = Version, Title = Title, Publisher = Publisher,
        Sha256 = Sha256, State = Enum.Parse<RulePackState>(State), ControlCount = ControlCount,
        Content = includeContent ? Content : null,
        Diff = string.IsNullOrEmpty(DiffJson) ? null : Json.Read<PackDiff>(DiffJson),
        ActivatedDate = ActivatedDate, ActivatedBy = ActivatedBy, RejectReason = RejectReason,
    };
}

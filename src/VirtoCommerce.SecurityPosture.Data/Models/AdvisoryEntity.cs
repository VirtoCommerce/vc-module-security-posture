using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class AdvisoryEntity : Entity
{
    [StringLength(128)] public string SourceId { get; set; }
    [StringLength(1024)] public string Summary { get; set; }
    public string Details { get; set; }
    public int Severity { get; set; }
    [StringLength(256)] public string PackageName { get; set; }
    [StringLength(64)] public string Introduced { get; set; }
    [StringLength(64)] public string Fixed { get; set; }
    public string AliasesJson { get; set; }
    public bool Exploited { get; set; }
    public DateTime? PublishedDate { get; set; }
    [StringLength(1024)] public string Url { get; set; }

    public Advisory ToModel() => new()
    {
        Id = Id, SourceId = SourceId, Summary = Summary, Details = Details, Severity = (Severity)Severity, PackageName = PackageName,
        Introduced = Introduced, Fixed = Fixed, Aliases = Json.Read<List<string>>(AliasesJson), Exploited = Exploited,
        PublishedDate = PublishedDate, Url = Url,
    };

    public static AdvisoryEntity FromModel(Advisory m) => new()
    {
        Id = m.Id, SourceId = m.SourceId, Summary = m.Summary, Details = m.Details, Severity = (int)m.Severity, PackageName = m.PackageName,
        Introduced = m.Introduced, Fixed = m.Fixed, AliasesJson = Json.Write(m.Aliases), Exploited = m.Exploited,
        PublishedDate = m.PublishedDate, Url = m.Url,
    };
}

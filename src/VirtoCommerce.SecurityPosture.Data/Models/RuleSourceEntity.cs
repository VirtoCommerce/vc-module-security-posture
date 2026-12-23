using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class RuleSourceEntity : AuditableEntity
{
    [StringLength(256)] public string Name { get; set; }
    [StringLength(32)] public string Kind { get; set; }
    [StringLength(1024)] public string Location { get; set; }
    [StringLength(512)] public string Path { get; set; }
    [StringLength(128)] public string Ref { get; set; }
    /// <summary>Token protected with ASP.NET Core Data Protection; never returned by the API.</summary>
    public string ProtectedToken { get; set; }
    public bool Enabled { get; set; }
    public bool AutoActivate { get; set; }
    public int Priority { get; set; }
    public bool IsSystem { get; set; }
    public DateTime? LastCheckedDate { get; set; }
    [StringLength(2048)] public string LastStatus { get; set; }
    public bool LastCheckSucceeded { get; set; }
    /// <summary>Who last saved the source's settings. ModifiedBy can't be used for four eyes: every check saves the row
    /// and the platform then stamps the check's account (a background job or whoever pressed Check now) on it.</summary>
    [StringLength(256)] public string ConfiguredBy { get; set; }

    public RuleSource ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Name = Name, Kind = Enum.Parse<RuleSourceKind>(Kind), Location = Location, Path = Path, Ref = Ref,
        HasToken = !string.IsNullOrEmpty(ProtectedToken), Enabled = Enabled, AutoActivate = AutoActivate, Priority = Priority,
        IsSystem = IsSystem, LastCheckedDate = LastCheckedDate, LastStatus = LastStatus, LastCheckSucceeded = LastCheckSucceeded,
        ConfiguredBy = ConfiguredBy ?? CreatedBy,
    };
}

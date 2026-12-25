using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class ProfileEntity : AuditableEntity
{
    [StringLength(256)] public string Name { get; set; }
    public bool IsDefault { get; set; }
    public string OverridesJson { get; set; }
    public string SlaJson { get; set; }

    public Profile ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Name = Name, IsDefault = IsDefault, Overrides = Json.Read<List<ProfileOverride>>(OverridesJson),
        SlaDays = string.IsNullOrEmpty(SlaJson) ? new Profile().SlaDays : Json.Read<Dictionary<string, int>>(SlaJson),
    };
}

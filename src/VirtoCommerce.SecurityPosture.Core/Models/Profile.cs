using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class Profile : AuditableEntity
{
    public string Name { get; set; }
    public bool IsDefault { get; set; }
    public IList<ProfileOverride> Overrides { get; set; } = [];
    public const int DefaultCriticalSlaDays = 7;
    public const int DefaultHighSlaDays = 30;
    public const int DefaultMediumSlaDays = 90;
    public const int DefaultLowSlaDays = 180;

    public IDictionary<string, int> SlaDays { get; set; } = new Dictionary<string, int>
    {
        ["Critical"] = DefaultCriticalSlaDays,
        ["High"] = DefaultHighSlaDays,
        ["Medium"] = DefaultMediumSlaDays,
        ["Low"] = DefaultLowSlaDays,
    };
}

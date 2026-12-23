using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RequirementCoverage
{
    public string Ref { get; set; }
    public IList<string> ControlIds { get; set; } = [];
    public string Status { get; set; }
}

using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class ProfileOverride
{
    public string ControlId { get; set; }
    public bool? Enabled { get; set; }
    public string Severity { get; set; }
    public IDictionary<string, object> Parameters { get; set; } = new Dictionary<string, object>();
    public string Reason { get; set; }
}

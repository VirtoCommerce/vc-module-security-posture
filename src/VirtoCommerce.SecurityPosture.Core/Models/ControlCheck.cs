using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class ControlCheck
{
    public IList<string> Facts { get; set; } = [];
    public string Cel { get; set; }
    /// <summary>Optional CEL returning the names of the failing items of a list check; shown as evidence when the check fails.</summary>
    public string Offenders { get; set; }
    /// <summary>Empty for CEL checks; "advisory" for package checks done by the advisory matcher.</summary>
    public string Kind { get; set; }
    public IList<string> Sources { get; set; } = [];
}

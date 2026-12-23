using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class CheckResult
{
    public string ControlId { get; set; }
    public string AssetType { get; set; }
    public string AssetKey { get; set; }
    public string AssetName { get; set; }
    public CheckOutcome Outcome { get; set; }
    public string Detail { get; set; }
    public IDictionary<string, object> Evidence { get; set; } = new Dictionary<string, object>();
}

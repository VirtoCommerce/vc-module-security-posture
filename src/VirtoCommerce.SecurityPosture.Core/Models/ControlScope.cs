using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class ControlScope
{
    /// <summary>installation, store, user, role, apiKey, oauthApp, module, package.</summary>
    public string Asset { get; set; } = "installation";
    public IList<string> Environments { get; set; } = [];
    public string WhenModule { get; set; }
    public IDictionary<string, string> Match { get; set; } = new Dictionary<string, string>();
}

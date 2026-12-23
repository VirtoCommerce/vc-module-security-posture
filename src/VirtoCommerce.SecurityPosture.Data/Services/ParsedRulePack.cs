using System.Collections.Generic;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class ParsedRulePack
{
    public string Id { get; set; }
    public string Version { get; set; }
    public string Title { get; set; }
    public string Publisher { get; set; }
    public IList<Control> Controls { get; set; } = [];
    public string Sha256 { get; set; }
}

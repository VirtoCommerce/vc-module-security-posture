using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class FrameworkCoverage
{
    public string Framework { get; set; }
    public string Title { get; set; }
    public int Requirements { get; set; }
    public int Passing { get; set; }
    public int Failing { get; set; }
    public int Accepted { get; set; }
    public bool Verified { get; set; }
    public IList<RequirementCoverage> Items { get; set; } = [];
}

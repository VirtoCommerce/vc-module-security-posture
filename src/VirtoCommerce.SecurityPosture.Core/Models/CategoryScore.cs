namespace VirtoCommerce.SecurityPosture.Core.Models;

public class CategoryScore
{
    public string Category { get; set; }
    public int Score { get; set; }
    public int Open { get; set; }
    public int Critical { get; set; }
    public int PointsToGain { get; set; }
    public int Controls { get; set; }
    public int Passing { get; set; }
}

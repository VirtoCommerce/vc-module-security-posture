namespace VirtoCommerce.SecurityPosture.Core.Models;

public class TaskMetric
{
    public string TaskId { get; set; }
    public string Iteration { get; set; }
    public string Device { get; set; }
    public string Channel { get; set; }
    public int Runs { get; set; }
    public double AverageClicks { get; set; }
    public double AverageSeconds { get; set; }
    public int Budget { get; set; }
}

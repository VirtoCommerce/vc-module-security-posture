namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>A name and how often it happened, for the guard's statistics.</summary>
public class NotificationCount
{
    public string Name { get; set; }
    public int Count { get; set; }
}

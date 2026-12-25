namespace VirtoCommerce.SecurityPosture.Core.Models;

public class GuardActorCount
{
    public string Actor { get; set; }
    public int Count { get; set; }
    /// <summary>A Backoffice user who can be made an operator (customers and unknown names can't).</summary>
    public bool CanBeOperator { get; set; }
}

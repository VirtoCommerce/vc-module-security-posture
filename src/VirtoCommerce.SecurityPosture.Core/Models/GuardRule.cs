namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>A guard rule from a rule pack (`guards:` section): CEL over the operation context and what a match does in Protect mode.</summary>
public class GuardRule
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public string On { get; set; }
    /// <summary>CEL over `op` (operation name), `actor`, `client`, `target`, `old`, `new` (maps); true when the rule applies.</summary>
    public string When { get; set; }
    public string Severity { get; set; }
    /// <summary>What a match does in Protect mode: needs access (default) or is only recorded.</summary>
    public GuardProtect Protect { get; set; } = GuardProtect.Access;
    public string PackId { get; set; }
    public string PackVersion { get; set; }
}

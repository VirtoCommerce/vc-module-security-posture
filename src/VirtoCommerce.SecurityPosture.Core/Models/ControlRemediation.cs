namespace VirtoCommerce.SecurityPosture.Core.Models;

public class ControlRemediation
{
    public string Kind { get; set; } = "guided";
    public string Guidance { get; set; }
    public string RequiresModule { get; set; }
    public string Risk { get; set; }
    public RemediationAction Action { get; set; }

    public RemediationKind GetKind() => Kind?.ToLowerInvariant() switch
    {
        "automatic" => RemediationKind.Automatic,
        "hosting" => RemediationKind.Hosting,
        _ => RemediationKind.Guided,
    };
}

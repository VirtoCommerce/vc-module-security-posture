using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>
/// One rule of good configuration, as defined in a rule pack (VC Rule Pack v1).
/// </summary>
public class Control
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public string Category { get; set; }
    /// <summary>critical, high, medium, low or from-advisory.</summary>
    public string Severity { get; set; }
    public IList<FrameworkRef> Frameworks { get; set; } = [];
    public ControlScope AppliesTo { get; set; } = new();
    public IDictionary<string, object> Parameters { get; set; } = new Dictionary<string, object>();
    public ControlCheck Check { get; set; } = new();
    public ControlRemediation Remediation { get; set; } = new();
    public IList<string> References { get; set; } = [];
    /// <summary>
    /// The title of a finding: what is wrong, where the control's title says what is right ("Security Guard is off" for
    /// "Security Guard is on"). {asset} stands for the asset's name. Empty: the finding takes the control's title.
    /// </summary>
    public string Problem { get; set; }
    /// <summary>Whom the fix affects: none (nobody notices), admins (backoffice users) or everyone (every user, customers too). Empty when the pack doesn't say.</summary>
    public string Impact { get; set; }
    /// <summary>Open findings of these controls together with this one are worse than each alone (a "toxic combination").</summary>
    public IList<ControlCombination> WorseWith { get; set; } = [];

    // Where the control comes from; set when the pack is loaded.
    public string PackId { get; set; }
    public string PackVersion { get; set; }
    public string SourceId { get; set; }

    /// <summary>The finding's title for an asset: the problem with the asset's name, or the control's title when the pack gives no problem.</summary>
    public string FindingTitle(string assetName)
    {
        if (string.IsNullOrWhiteSpace(Problem))
        {
            return Title;
        }
        var asset = string.IsNullOrEmpty(assetName) ? "?" : assetName;
        return Problem.Replace("{asset}", asset, System.StringComparison.Ordinal);
    }

    public Severity GetSeverity() => Severity?.ToLowerInvariant() switch
    {
        "critical" => Models.Severity.Critical,
        "high" => Models.Severity.High,
        "low" => Models.Severity.Low,
        _ => Models.Severity.Medium,
    };
}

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

public class FrameworkRef
{
    public string Framework { get; set; }
    public string Ref { get; set; }
}

public class ControlScope
{
    /// <summary>installation, store, user, role, apiKey, oauthApp, module, package.</summary>
    public string Asset { get; set; } = "installation";
    public IList<string> Environments { get; set; } = [];
    public string WhenModule { get; set; }
    public IDictionary<string, string> Match { get; set; } = new Dictionary<string, string>();
}

public class ControlCheck
{
    public IList<string> Facts { get; set; } = [];
    public string Cel { get; set; }
    /// <summary>Optional CEL returning the names of the failing items of a list check; shown as evidence when the check fails.</summary>
    public string Offenders { get; set; }
    /// <summary>Empty for CEL checks; "advisory" for package checks done by the advisory matcher.</summary>
    public string Kind { get; set; }
    public IList<string> Sources { get; set; } = [];
}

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

public class RemediationAction
{
    /// <summary>setSetting, setObjectSetting, deactivateApiKey, lockUser.</summary>
    public string Type { get; set; }
    public string Name { get; set; }
    public string ObjectType { get; set; }
    public object Value { get; set; }
}

/// <summary>Another control whose open finding makes this one worse, and why.</summary>
public class ControlCombination
{
    public string Control { get; set; }
    public string Text { get; set; }
}

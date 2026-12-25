using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Sources;

/// <summary>Writes the custom rules pack as YAML (VC Rule Pack v1).</summary>
public static class CustomPackWriter
{
    public static string Write(string id, string version, string title, string publisher, IList<Control> controls)
    {
        var doc = new
        {
            apiVersion = "securityposture.virtocommerce.com/v1",
            kind = "RulePack",
            metadata = new { id, version, title, publisher },
            controls = controls.Select(ToYaml),
        };
        return new YamlDotNet.Serialization.SerializerBuilder()
            .WithNamingConvention(YamlDotNet.Serialization.NamingConventions.NullNamingConvention.Instance)
            .ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull)
            .Build().Serialize(doc);
    }

    private static object ToYaml(Control c) => new
    {
        id = c.Id,
        title = c.Title,
        description = c.Description,
        category = c.Category ?? ControlCategories.ApplicationHardening,
        severity = c.Severity ?? "medium",
        appliesTo = ScopeYaml(c.AppliesTo),
        check = CheckYaml(c.Check),
        remediation = RemediationYaml(c.Remediation),
    };

    private static object ScopeYaml(ControlScope scope) =>
        new { asset = scope?.Asset ?? "installation", environments = scope?.Environments ?? [] };

    private static object CheckYaml(ControlCheck check) => new { facts = check?.Facts ?? [], cel = check?.Cel };

    private static object RemediationYaml(ControlRemediation remediation) =>
        new { kind = remediation?.Kind ?? "guided", guidance = remediation?.Guidance };
}

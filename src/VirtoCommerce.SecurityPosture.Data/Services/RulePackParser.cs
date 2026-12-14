using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using VirtoCommerce.SecurityPosture.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class ParsedRulePack
{
    public string Id { get; set; }
    public string Version { get; set; }
    public string Title { get; set; }
    public string Publisher { get; set; }
    public IList<Control> Controls { get; set; } = [];
    public string Sha256 { get; set; }
}

/// <summary>Reads VC Rule Pack v1 documents (YAML or JSON) and validates what the module can enforce.</summary>
public static class RulePackParser
{
    private static readonly string[] _allowedActions = ["setSetting", "setObjectSetting", "deactivateApiKey", "lockUser"];
    private static readonly string[] _allowedImpacts = ["none", "admins", "everyone"];
    private const int MaxCombinationText = 512;
    private const int MaxProblemLength = 256;
    private static readonly string[] _allowedAssets = ["installation", "store", "apiKey", "oauthApp", "package", "platform"];
    private static readonly char[] _versionSeparators = ['.', '-'];

    private static readonly IDeserializer _yaml = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    // internal, not private: YamlDotNet sets these properties through reflection
    internal sealed class PackDocument
    {
        public string ApiVersion { get; set; }
        public string Kind { get; set; }
        public PackMetadata Metadata { get; set; }
        public List<Control> Controls { get; set; } = [];
    }

    internal sealed class PackMetadata
    {
        public string Id { get; set; }
        public string Version { get; set; }
        public string Title { get; set; }
        public string Publisher { get; set; }
    }

    public static ParsedRulePack Parse(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            throw new InvalidOperationException("The rule pack is empty.");
        }
        PackDocument doc;
        try
        {
            doc = _yaml.Deserialize<PackDocument>(content);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException("The rule pack is not valid YAML or JSON: " + ex.Message, ex);
        }
        ValidateHeader(doc);

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var control in doc.Controls)
        {
            if (string.IsNullOrEmpty(control.Id) || !ids.Add(control.Id))
            {
                throw new InvalidOperationException($"Control id '{control.Id}' is missing or repeated.");
            }
            PrepareControl(control, doc.Metadata);
        }

        return new ParsedRulePack
        {
            Id = doc.Metadata.Id,
            Version = doc.Metadata.Version,
            Title = doc.Metadata.Title ?? doc.Metadata.Id,
            Publisher = doc.Metadata.Publisher,
            Controls = doc.Controls,
            Sha256 = Sha256(content),
        };
    }

    private static void ValidateHeader(PackDocument doc)
    {
        if (doc is null || doc.ApiVersion != "securityposture.virtocommerce.com/v1" || doc.Kind != "RulePack")
        {
            throw new InvalidOperationException("Not a VC Rule Pack v1 (apiVersion securityposture.virtocommerce.com/v1, kind RulePack).");
        }
        if (string.IsNullOrEmpty(doc.Metadata?.Id) || string.IsNullOrEmpty(doc.Metadata.Version))
        {
            throw new InvalidOperationException("The rule pack has no metadata.id or metadata.version.");
        }
    }

    private static void PrepareControl(Control control, PackMetadata metadata)
    {
        control.AppliesTo ??= new ControlScope();
        control.Check ??= new ControlCheck();
        control.Remediation ??= new ControlRemediation();
        control.Parameters = Normalize(control.Parameters);
        ValidateScopeAndCheck(control);
        var action = control.Remediation.Action;
        if (action is not null && !_allowedActions.Contains(action.Type))
        {
            throw new InvalidOperationException($"Control {control.Id}: remediation action '{action.Type}' is not built into the module.");
        }
        if (action?.Value is string s)
        {
            action.Value = NormalizeScalar(s);
        }
        ValidateImpactAndCombinations(control);
        control.PackId = metadata.Id;
        control.PackVersion = metadata.Version;
    }

    private static void ValidateScopeAndCheck(Control control)
    {
        if (!_allowedAssets.Contains(control.AppliesTo.Asset ?? "installation"))
        {
            throw new InvalidOperationException($"Control {control.Id}: asset '{control.AppliesTo.Asset}' is not supported.");
        }
        if (control.Check.Kind != "advisory" && string.IsNullOrWhiteSpace(control.Check.Cel))
        {
            throw new InvalidOperationException($"Control {control.Id} has no check.cel.");
        }
    }

    private static void ValidateImpactAndCombinations(Control control)
    {
        if (!string.IsNullOrEmpty(control.Impact))
        {
            control.Impact = control.Impact.Trim().ToLowerInvariant();
            if (!_allowedImpacts.Contains(control.Impact))
            {
                throw new InvalidOperationException($"Control {control.Id}: impact '{control.Impact}' must be none, admins or everyone.");
            }
        }
        if (control.Problem is { Length: > MaxProblemLength })
        {
            throw new InvalidOperationException($"Control {control.Id}: problem is longer than {MaxProblemLength} characters.");
        }
        ValidateCombinations(control);
    }

    private static void ValidateCombinations(Control control)
    {
        control.WorseWith ??= [];
        foreach (var combination in control.WorseWith)
        {
            if (string.IsNullOrWhiteSpace(combination?.Control) || string.Equals(combination.Control, control.Id, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Control {control.Id}: each worseWith entry names another control.");
            }
            if (string.IsNullOrWhiteSpace(combination.Text) || combination.Text.Length > MaxCombinationText)
            {
                throw new InvalidOperationException($"Control {control.Id}: worseWith {combination.Control} needs a text of at most {MaxCombinationText} characters.");
            }
        }
    }

    public static string Sha256(string content) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    public static int CompareVersions(string a, string b)
    {
        var pa = (a ?? "0").Split(_versionSeparators);
        var pb = (b ?? "0").Split(_versionSeparators);
        for (var i = 0; i < Math.Max(pa.Length, pb.Length); i++)
        {
            var x = i < pa.Length ? pa[i] : "0";
            var y = i < pb.Length ? pb[i] : "0";
            var c = long.TryParse(x, out var lx) && long.TryParse(y, out var ly) ? lx.CompareTo(ly) : string.CompareOrdinal(x, y);
            if (c != 0)
            {
                return c;
            }
        }
        return 0;
    }

    private static Dictionary<string, object> Normalize(IDictionary<string, object> values)
    {
        var result = new Dictionary<string, object>();
        foreach (var (k, v) in values ?? new Dictionary<string, object>())
        {
            result[k] = v is string s ? NormalizeScalar(s) : v;
        }
        return result;
    }

    private static object NormalizeScalar(string s)
    {
        if (long.TryParse(s, out var l))
        {
            return l;
        }
        if (s is "true" or "false")
        {
            return s == "true";
        }
        return s;
    }
}

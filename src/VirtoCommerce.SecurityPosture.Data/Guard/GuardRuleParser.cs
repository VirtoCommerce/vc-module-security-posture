using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>Reads the `guards:` section of a VC Rule Pack v1 document (YAML or JSON).</summary>
public static class GuardRuleParser
{
    public const string BuiltinPackFile = "vc-guard.yaml";
    public const string BuiltinPackId = "vc-guard";

    private static readonly string[] _operations =
    [
        GuardOperations.UserChanging, GuardOperations.UserPassword, GuardOperations.RoleChanging, GuardOperations.ApiKeySaving,
        GuardOperations.OAuthAppSaving, GuardOperations.ModuleChanging, GuardOperations.SettingSaving, GuardOperations.Impersonation,
    ];

    private static readonly IDeserializer _yaml = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    // internal, not private: YamlDotNet sets these properties through reflection
    internal sealed class GuardPackDocument
    {
        public string ApiVersion { get; set; }
        public string Kind { get; set; }
        public GuardPackMetadata Metadata { get; set; }
        public List<GuardRuleDocument> Guards { get; set; } = [];
    }

    internal sealed class GuardPackMetadata
    {
        public string Id { get; set; }
        public string Version { get; set; }
    }

    internal sealed class GuardRuleDocument
    {
        public string Id { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public string On { get; set; }
        public string When { get; set; }
        public string Severity { get; set; }
        public string Protect { get; set; }
    }

    /// <summary>The guard rules of a pack; an empty list when the pack has no `guards:` section.</summary>
    public static IList<GuardRule> Parse(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            throw new InvalidOperationException("The rule pack is empty.");
        }
        GuardPackDocument doc;
        try
        {
            doc = _yaml.Deserialize<GuardPackDocument>(content);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException("The rule pack is not valid YAML or JSON: " + ex.Message, ex);
        }
        ValidateHeader(doc);

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rules = new List<GuardRule>();
        foreach (var item in doc.Guards ?? [])
        {
            if (string.IsNullOrEmpty(item.Id) || !ids.Add(item.Id))
            {
                throw new InvalidOperationException($"Guard rule id '{item.Id}' is missing or repeated.");
            }
            rules.Add(ToRule(item, doc.Metadata));
        }
        return rules;
    }

    private static void ValidateHeader(GuardPackDocument doc)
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

    /// <summary>The rules of the pack built into the module.</summary>
    public static IList<GuardRule> ParseBuiltin() => Parse(RuleSourceService.ReadEmbedded(BuiltinPackFile));

    private static GuardRule ToRule(GuardRuleDocument item, GuardPackMetadata metadata)
    {
        if (!_operations.Contains(item.On))
        {
            throw new InvalidOperationException($"Guard rule {item.Id}: operation '{item.On}' is not guarded. Use one of: {string.Join(", ", _operations)}.");
        }
        if (string.IsNullOrWhiteSpace(item.When))
        {
            throw new InvalidOperationException($"Guard rule {item.Id} has no `when` expression.");
        }
        return new GuardRule
        {
            Id = item.Id,
            Title = item.Title ?? item.Id,
            Description = item.Description,
            On = item.On,
            When = item.When.Trim(),
            Severity = item.Severity,
            Protect = ParseProtect(item),
            PackId = metadata.Id,
            PackVersion = metadata.Version,
        };
    }

    /// <summary>`protect: access` (default) or `protect: notify`.</summary>
    private static GuardProtect ParseProtect(GuardRuleDocument item)
    {
        if (string.IsNullOrWhiteSpace(item.Protect))
        {
            return GuardProtect.Access;
        }
        if (Enum.TryParse<GuardProtect>(item.Protect.Trim(), ignoreCase: true, out var protect) && Enum.IsDefined(protect)
            && !int.TryParse(item.Protect, out _))
        {
            return protect;
        }
        throw new InvalidOperationException($"Guard rule {item.Id}: protect '{item.Protect}' is not known; use access or notify.");
    }
}

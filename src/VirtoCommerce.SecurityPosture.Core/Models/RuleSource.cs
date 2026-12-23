using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RuleSource : AuditableEntity
{
    public string Name { get; set; }
    public RuleSourceKind Kind { get; set; }
    /// <summary>Folder, URL, or owner/repo for GitHub.</summary>
    public string Location { get; set; }
    public string Path { get; set; }
    public string Ref { get; set; }
    public bool HasToken { get; set; }
    /// <summary>Write-only: set to change the token; never returned.</summary>
    public string Token { get; set; }
    public bool Enabled { get; set; } = true;
    public bool AutoActivate { get; set; }
    public int Priority { get; set; }
    public bool IsSystem { get; set; }
    public DateTime? LastCheckedDate { get; set; }
    public string LastStatus { get; set; }
    public bool LastCheckSucceeded { get; set; }
    /// <summary>Read-only: who last saved the source's settings. That person can't activate the packs it brings in.</summary>
    public string ConfiguredBy { get; set; }
}

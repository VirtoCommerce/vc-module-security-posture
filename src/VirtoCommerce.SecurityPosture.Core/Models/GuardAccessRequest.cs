using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Access for operators to every risky change, for a while.</summary>
public class GuardAccessRequest
{
    public IList<string> Users { get; set; } = [];
    /// <summary>1 to 24; emergency access lasts at most 1.</summary>
    public int Hours { get; set; } = 1;
    public string Reason { get; set; }
    /// <summary>An operator opens access for themself alone, without a second person, for at most an hour.</summary>
    public bool Emergency { get; set; }
}

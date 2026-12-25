namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>What a rule does in Protect mode.</summary>
public enum GuardProtect
{
    /// <summary>The change needs active access of an operator.</summary>
    Access,
    /// <summary>The change is only recorded.</summary>
    Notify,
}

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Kinds of guard requests.</summary>
public static class GuardRequestKinds
{
    /// <summary>A temporary operator (access to every risky change); approved, it runs until <see cref="GuardRequest.ExpiresDate"/>.</summary>
    public const string Access = "access";
    /// <summary>Leaving Protect mode, waiting for a second person.</summary>
    public const string LowerMode = "level";
}

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>What the guard does with an operation that matches a rule.</summary>
public enum GuardAction
{
    Allow,
    Notify,
    RequireApproval,
    Block,
}

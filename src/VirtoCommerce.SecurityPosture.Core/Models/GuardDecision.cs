namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The guard's answer for one operation.</summary>
public class GuardDecision
{
    public GuardAction Action { get; set; }
    public GuardMode Mode { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    /// <summary>Set when the operator needs access: the access request waiting for another person.</summary>
    public string RequestId { get; set; }
    public string RequestNumber { get; set; }
    /// <summary>Set when active access let the operation through: the access (a guard request of kind access).</summary>
    public string PermitId { get; set; }
    public string Message { get; set; }
    public string EventId { get; set; }

    public bool Allowed => Action is GuardAction.Allow or GuardAction.Notify;
}

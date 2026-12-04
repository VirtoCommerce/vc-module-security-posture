using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

/// <summary>
/// Security Guard recorded (Notify), stopped for approval (RequireApproval) or blocked (Block) an operation. For integrators:
/// the Webhooks module can forward it to a SIEM or a chat channel.
/// </summary>
public class GuardDecisionEvent : DomainEvent
{
    public GuardDecisionEvent(GuardDecision decision, GuardEvent guardEvent)
    {
        Decision = decision;
        GuardEvent = guardEvent;
    }

    public GuardDecision Decision { get; }

    /// <summary>The audit record: operation, actor, client, target, rule, level.</summary>
    public GuardEvent GuardEvent { get; }
}

/// <summary>A guard request was created, approved, rejected, used or expired.</summary>
public class GuardRequestStateChangedEvent : DomainEvent
{
    public GuardRequestStateChangedEvent(GuardRequest request)
    {
        Request = request;
    }

    public GuardRequest Request { get; }
}

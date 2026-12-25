using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

/// <summary>A guard request was created, approved, rejected, used or expired.</summary>
public class GuardRequestStateChangedEvent : DomainEvent
{
    public GuardRequestStateChangedEvent(GuardRequest request)
    {
        Request = request;
    }

    public GuardRequest Request { get; }
}

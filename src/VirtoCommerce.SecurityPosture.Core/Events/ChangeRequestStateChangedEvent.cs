using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

public class ChangeRequestStateChangedEvent : DomainEvent
{
    public ChangeRequestStateChangedEvent(ChangeRequest changeRequest)
    {
        ChangeRequest = changeRequest;
    }

    public ChangeRequest ChangeRequest { get; }
}

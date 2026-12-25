using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

public class AssessmentCompletedEvent : DomainEvent
{
    public AssessmentCompletedEvent(Assessment assessment)
    {
        Assessment = assessment;
    }

    public Assessment Assessment { get; }
}

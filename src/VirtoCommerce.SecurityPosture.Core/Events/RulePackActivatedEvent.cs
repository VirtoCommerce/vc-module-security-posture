using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

public class RulePackActivatedEvent : DomainEvent
{
    public RulePackActivatedEvent(RulePackVersion packVersion)
    {
        PackVersion = packVersion;
    }

    public RulePackVersion PackVersion { get; }
}

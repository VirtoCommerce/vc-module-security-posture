using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Events;

/// <summary>A finding opened, regressed, was resolved or changed state. Picked up by the Webhooks module for SIEM export.</summary>
public class FindingStateChangedEvent : DomainEvent
{
    public FindingStateChangedEvent(Finding finding, FindingState? fromState)
    {
        Finding = finding;
        FromState = fromState;
    }

    public Finding Finding { get; }
    public FindingState? FromState { get; }
}

public class AssessmentCompletedEvent : DomainEvent
{
    public AssessmentCompletedEvent(Assessment assessment)
    {
        Assessment = assessment;
    }

    public Assessment Assessment { get; }
}

public class ChangeRequestStateChangedEvent : DomainEvent
{
    public ChangeRequestStateChangedEvent(ChangeRequest changeRequest)
    {
        ChangeRequest = changeRequest;
    }

    public ChangeRequest ChangeRequest { get; }
}

public class RulePackActivatedEvent : DomainEvent
{
    public RulePackActivatedEvent(RulePackVersion packVersion)
    {
        PackVersion = packVersion;
    }

    public RulePackVersion PackVersion { get; }
}

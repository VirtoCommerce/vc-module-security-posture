using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class FindingEvent : Entity
{
    public string FindingId { get; set; }
    public string Type { get; set; }
    public FindingState? FromState { get; set; }
    public FindingState? ToState { get; set; }
    public string Actor { get; set; }
    public ActorType ActorType { get; set; }
    public string Client { get; set; }
    public string Comment { get; set; }
    public DateTime CreatedDate { get; set; }
}

using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class FindingEventEntity : Entity
{
    [StringLength(128)] public string FindingId { get; set; }
    [StringLength(64)] public string Type { get; set; }
    [StringLength(32)] public string FromState { get; set; }
    [StringLength(32)] public string ToState { get; set; }
    [StringLength(256)] public string Actor { get; set; }
    [StringLength(32)] public string ActorType { get; set; }
    [StringLength(256)] public string Client { get; set; }
    [StringLength(2048)] public string Comment { get; set; }
    public DateTime CreatedDate { get; set; }

    public FindingEvent ToModel() => new()
    {
        Id = Id, FindingId = FindingId, Type = Type,
        FromState = Enum.TryParse<FindingState>(FromState, out var f) ? f : null,
        ToState = Enum.TryParse<FindingState>(ToState, out var t) ? t : null,
        Actor = Actor, ActorType = Enum.TryParse<ActorType>(ActorType, out var a) ? a : Core.Models.ActorType.System,
        Client = Client, Comment = Comment, CreatedDate = CreatedDate,
    };

    public static FindingEventEntity FromModel(FindingEvent m) => new()
    {
        Id = m.Id, FindingId = m.FindingId, Type = m.Type, FromState = m.FromState?.ToString(), ToState = m.ToState?.ToString(),
        Actor = m.Actor, ActorType = m.ActorType.ToString(), Client = m.Client, Comment = m.Comment, CreatedDate = m.CreatedDate,
    };
}

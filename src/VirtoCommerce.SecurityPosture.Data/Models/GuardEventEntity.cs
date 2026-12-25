using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class GuardEventEntity : Entity
{
    public DateTime CreatedDate { get; set; }
    [StringLength(GuardColumns.Operation)] public string Operation { get; set; }
    [StringLength(GuardColumns.Code)] public string Action { get; set; }
    public int Level { get; set; }
    [StringLength(GuardColumns.Id)] public string RuleId { get; set; }
    [StringLength(GuardColumns.Title)] public string RuleTitle { get; set; }
    [StringLength(GuardColumns.Code)] public string Severity { get; set; }
    [StringLength(GuardColumns.Name)] public string Actor { get; set; }
    [StringLength(GuardColumns.Name)] public string Client { get; set; }
    [StringLength(GuardColumns.Operation)] public string IpAddress { get; set; }
    [StringLength(GuardColumns.Name)] public string TargetKey { get; set; }
    [StringLength(GuardColumns.Title)] public string TargetName { get; set; }
    [StringLength(GuardColumns.Summary)] public string Summary { get; set; }
    [StringLength(GuardColumns.Id)] public string RequestId { get; set; }
    [StringLength(GuardColumns.Id)] public string PermitId { get; set; }
    public bool AfterTheFact { get; set; }
    [StringLength(GuardColumns.Operation)] public string Reason { get; set; }

    public GuardEvent ToModel() => new()
    {
        Id = Id, CreatedDate = CreatedDate, Operation = Operation,
        Action = Enum.TryParse<GuardAction>(Action, out var action) ? action : GuardAction.Notify,
        Mode = Level >= (int)GuardMode.Protect ? GuardMode.Protect : (GuardMode)Level, RuleId = RuleId, RuleTitle = RuleTitle, Severity = Severity, Actor = Actor, Client = Client,
        IpAddress = IpAddress, TargetKey = TargetKey, TargetName = TargetName, Summary = Summary, RequestId = RequestId,
        PermitId = PermitId, AfterTheFact = AfterTheFact, Reason = Reason,
    };

    public static GuardEventEntity FromModel(GuardEvent m) => new()
    {
        Id = m.Id, CreatedDate = m.CreatedDate, Operation = GuardColumns.Truncate(m.Operation, GuardColumns.Operation), Action = m.Action.ToString(), Level = (int)m.Mode,
        RuleId = m.RuleId, RuleTitle = GuardColumns.Truncate(m.RuleTitle, GuardColumns.Title), Severity = m.Severity, Actor = GuardColumns.Truncate(m.Actor, GuardColumns.Name),
        Client = GuardColumns.Truncate(m.Client, GuardColumns.Name), IpAddress = GuardColumns.Truncate(m.IpAddress, GuardColumns.Operation), TargetKey = GuardColumns.Truncate(m.TargetKey, GuardColumns.Name),
        TargetName = GuardColumns.Truncate(m.TargetName, GuardColumns.Title), Summary = GuardColumns.Truncate(m.Summary, GuardColumns.Summary), RequestId = m.RequestId, PermitId = m.PermitId,
        AfterTheFact = m.AfterTheFact, Reason = m.Reason,
    };
}

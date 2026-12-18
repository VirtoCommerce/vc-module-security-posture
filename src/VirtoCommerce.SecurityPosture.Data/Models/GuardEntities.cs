using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;

namespace VirtoCommerce.SecurityPosture.Data.Models;

/// <summary>Column lengths of the guard tables.</summary>
internal static class GuardColumns
{
    public const int Code = 32;
    public const int Operation = 64;
    public const int Id = 128;
    public const int Name = 256;
    public const int Title = 512;
    public const int Summary = 1024;
    public const int Comment = 2048;

    // the context comes from requests: long values are cut to the column, never rejected
    public static string Truncate(string value, int length) => value is null || value.Length <= length ? value : value[..length];
}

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

public class GuardRequestEntity : AuditableEntity
{
    [StringLength(GuardColumns.Code)] public string Number { get; set; }
    [StringLength(GuardColumns.Code)] public string Kind { get; set; }
    [StringLength(GuardColumns.Operation)] public string Operation { get; set; }
    [StringLength(GuardColumns.Id)] public string RuleId { get; set; }
    [StringLength(GuardColumns.Title)] public string RuleTitle { get; set; }
    [StringLength(GuardColumns.Summary)] public string Summary { get; set; }
    [StringLength(GuardColumns.Name)] public string TargetKey { get; set; }
    [StringLength(GuardColumns.Title)] public string TargetName { get; set; }
    [StringLength(GuardColumns.Id)] public string Fingerprint { get; set; }
    [StringLength(GuardColumns.Name)] public string RequestedBy { get; set; }
    [StringLength(GuardColumns.Name)] public string Client { get; set; }
    [StringLength(GuardColumns.Code)] public string State { get; set; }
    [StringLength(GuardColumns.Name)] public string DecidedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    [StringLength(GuardColumns.Comment)] public string Comment { get; set; }
    public DateTime? ExpiresDate { get; set; }
    public DateTime? UsedDate { get; set; }
    public int? Level { get; set; }
    public string OldJson { get; set; }
    public string NewJson { get; set; }

    public GuardRequest ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Number = Number, Kind = Kind, Operation = Operation, RuleId = RuleId, RuleTitle = RuleTitle, Summary = Summary,
        TargetKey = TargetKey, TargetName = TargetName, RequestedBy = RequestedBy, Client = Client,
        State = Enum.Parse<GuardRequestState>(State), DecidedBy = DecidedBy, DecidedDate = DecidedDate, Comment = Comment,
        ExpiresDate = ExpiresDate, UsedDate = UsedDate, Mode = (GuardMode?)Level,
        // no stored values stay null, so a request without them isn't saved back with an empty map
        Old = string.IsNullOrEmpty(OldJson) ? null : ReadMap(OldJson),
        New = string.IsNullOrEmpty(NewJson) ? null : ReadMap(NewJson),
    };

    public GuardRequestEntity FromModel(GuardRequest m)
    {
        Id = m.Id; CreatedBy = m.CreatedBy; CreatedDate = m.CreatedDate; ModifiedBy = m.ModifiedBy; ModifiedDate = m.ModifiedDate;
        Number = m.Number; Kind = m.Kind; Operation = GuardColumns.Truncate(m.Operation, GuardColumns.Operation); RuleId = m.RuleId;
        RuleTitle = GuardColumns.Truncate(m.RuleTitle, GuardColumns.Title); Summary = GuardColumns.Truncate(m.Summary, GuardColumns.Summary);
        TargetKey = GuardColumns.Truncate(m.TargetKey, GuardColumns.Name); TargetName = GuardColumns.Truncate(m.TargetName, GuardColumns.Title);
        RequestedBy = GuardColumns.Truncate(m.RequestedBy, GuardColumns.Name); Client = GuardColumns.Truncate(m.Client, GuardColumns.Name);
        State = m.State.ToString(); DecidedBy = m.DecidedBy; DecidedDate = m.DecidedDate; Comment = GuardColumns.Truncate(m.Comment, GuardColumns.Comment);
        ExpiresDate = m.ExpiresDate; UsedDate = m.UsedDate; Level = (int?)m.Mode;
        OldJson = m.Old is null ? null : Json.Write(m.Old);
        NewJson = m.New is null ? null : Json.Write(m.New);
        return this;
    }

    private static Dictionary<string, object> ReadMap(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return FactJson.FromElement(doc.RootElement) as Dictionary<string, object>;
    }
}

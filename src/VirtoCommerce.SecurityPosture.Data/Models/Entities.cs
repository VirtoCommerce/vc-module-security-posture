using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Text.Json.Serialization;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Domain;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

internal static class Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Write<T>(T value) => value is null ? null : JsonSerializer.Serialize(value, Options);

    public static T Read<T>(string json) where T : new()
    {
        if (string.IsNullOrEmpty(json))
        {
            return new T();
        }
        return JsonSerializer.Deserialize<T>(json, Options) ?? new T();
    }
}

public class AssessmentEntity : AuditableEntity, IDataEntity<AssessmentEntity, Assessment>
{
    [StringLength(128)] public string ProfileId { get; set; }
    [StringLength(64)] public string Trigger { get; set; }
    [StringLength(256)] public string TriggerKey { get; set; }
    [StringLength(128)] public string ScenarioId { get; set; }
    [StringLength(32)] public string State { get; set; }
    public DateTime? StartedDate { get; set; }
    public DateTime? CompletedDate { get; set; }
    public int Score { get; set; }
    public string ScoreByCategoryJson { get; set; }
    public int Passed { get; set; }
    public int Failed { get; set; }
    public int Errors { get; set; }
    public int NotApplicable { get; set; }
    public int OpenedFindings { get; set; }
    public int ResolvedFindings { get; set; }
    public int RegressedFindings { get; set; }
    [StringLength(128)] public string FactsHash { get; set; }
    [StringLength(2048)] public string Error { get; set; }
    public string ResultsJson { get; set; }

    public Assessment ToModel(Assessment model)
    {
        model.Id = Id; model.CreatedBy = CreatedBy; model.CreatedDate = CreatedDate; model.ModifiedBy = ModifiedBy; model.ModifiedDate = ModifiedDate;
        model.ProfileId = ProfileId; model.Trigger = Trigger; model.TriggerKey = TriggerKey; model.ScenarioId = ScenarioId;
        model.State = Enum.Parse<AssessmentState>(State);
        model.StartedDate = StartedDate; model.CompletedDate = CompletedDate; model.Score = Score;
        model.ScoreByCategory = Json.Read<Dictionary<string, int>>(ScoreByCategoryJson);
        model.Passed = Passed; model.Failed = Failed; model.Errors = Errors; model.NotApplicable = NotApplicable;
        model.OpenedFindings = OpenedFindings; model.ResolvedFindings = ResolvedFindings; model.RegressedFindings = RegressedFindings;
        model.FactsHash = FactsHash; model.Error = Error;
        model.Results = ResultsJson is null ? [] : Json.Read<List<CheckResult>>(ResultsJson);
        return model;
    }

    public AssessmentEntity FromModel(Assessment model, PrimaryKeyResolvingMap pkMap)
    {
        pkMap.AddPair(model, this);
        Id = model.Id; CreatedBy = model.CreatedBy; CreatedDate = model.CreatedDate; ModifiedBy = model.ModifiedBy; ModifiedDate = model.ModifiedDate;
        ProfileId = model.ProfileId; Trigger = model.Trigger; TriggerKey = model.TriggerKey; ScenarioId = model.ScenarioId;
        State = model.State.ToString(); StartedDate = model.StartedDate; CompletedDate = model.CompletedDate; Score = model.Score;
        ScoreByCategoryJson = Json.Write(model.ScoreByCategory);
        Passed = model.Passed; Failed = model.Failed; Errors = model.Errors; NotApplicable = model.NotApplicable;
        OpenedFindings = model.OpenedFindings; ResolvedFindings = model.ResolvedFindings; RegressedFindings = model.RegressedFindings;
        FactsHash = model.FactsHash; Error = model.Error; ResultsJson = Json.Write(model.Results);
        return this;
    }

    public void Patch(AssessmentEntity target)
    {
        target.State = State; target.StartedDate = StartedDate; target.CompletedDate = CompletedDate; target.Score = Score;
        target.ScoreByCategoryJson = ScoreByCategoryJson; target.Passed = Passed; target.Failed = Failed; target.Errors = Errors;
        target.NotApplicable = NotApplicable; target.OpenedFindings = OpenedFindings; target.ResolvedFindings = ResolvedFindings;
        target.RegressedFindings = RegressedFindings; target.FactsHash = FactsHash; target.Error = Error; target.ResultsJson = ResultsJson;
    }
}

public class FindingEntity : AuditableEntity, IDataEntity<FindingEntity, Finding>
{
    [StringLength(512)] public string Fingerprint { get; set; }
    [StringLength(128)] public string ControlId { get; set; }
    [StringLength(512)] public string Title { get; set; }
    [StringLength(64)] public string Category { get; set; }
    public int Severity { get; set; }
    [StringLength(64)] public string AssetType { get; set; }
    [StringLength(256)] public string AssetKey { get; set; }
    [StringLength(512)] public string AssetName { get; set; }
    [StringLength(32)] public string State { get; set; }
    [StringLength(128)] public string OwnerId { get; set; }
    [StringLength(256)] public string OwnerName { get; set; }
    public DateTime? DueDate { get; set; }
    public DateTime FirstSeenDate { get; set; }
    public DateTime LastSeenDate { get; set; }
    public DateTime? ResolvedDate { get; set; }
    [StringLength(128)] public string LastAssessmentId { get; set; }
    [StringLength(32)] public string RemediationKind { get; set; }
    [StringLength(2048)] public string Detail { get; set; }
    public string EvidenceJson { get; set; }
    public string FrameworksJson { get; set; }
    public string AdvisoryIdsJson { get; set; }
    public bool Exploited { get; set; }
    [StringLength(128)] public string ExternalKey { get; set; }
    [StringLength(1024)] public string ExternalUrl { get; set; }
    [StringLength(128)] public string ScenarioId { get; set; }
    public int RegressionCount { get; set; }

    public Finding ToModel(Finding model)
    {
        model.Id = Id; model.CreatedBy = CreatedBy; model.CreatedDate = CreatedDate; model.ModifiedBy = ModifiedBy; model.ModifiedDate = ModifiedDate;
        model.Fingerprint = Fingerprint; model.ControlId = ControlId; model.Title = Title; model.Category = Category;
        model.Severity = (Severity)Severity; model.AssetType = AssetType; model.AssetKey = AssetKey; model.AssetName = AssetName;
        model.State = Enum.Parse<FindingState>(State); model.OwnerId = OwnerId; model.OwnerName = OwnerName; model.DueDate = DueDate;
        model.FirstSeenDate = FirstSeenDate; model.LastSeenDate = LastSeenDate; model.ResolvedDate = ResolvedDate;
        model.LastAssessmentId = LastAssessmentId;
        model.RemediationKind = Enum.TryParse<RemediationKind>(RemediationKind, out var kind) ? kind : Core.Models.RemediationKind.Guided;
        model.Detail = Detail; model.Evidence = Json.Read<Dictionary<string, object>>(EvidenceJson);
        model.Frameworks = Json.Read<List<FrameworkRef>>(FrameworksJson); model.AdvisoryIds = Json.Read<List<string>>(AdvisoryIdsJson);
        model.Exploited = Exploited; model.ExternalKey = ExternalKey; model.ExternalUrl = ExternalUrl; model.ScenarioId = ScenarioId;
        model.RegressionCount = RegressionCount;
        return model;
    }

    public FindingEntity FromModel(Finding model, PrimaryKeyResolvingMap pkMap)
    {
        pkMap.AddPair(model, this);
        Id = model.Id; CreatedBy = model.CreatedBy; CreatedDate = model.CreatedDate; ModifiedBy = model.ModifiedBy; ModifiedDate = model.ModifiedDate;
        Fingerprint = model.Fingerprint; ControlId = model.ControlId; Title = model.Title; Category = model.Category;
        Severity = (int)model.Severity; AssetType = model.AssetType; AssetKey = model.AssetKey; AssetName = model.AssetName;
        State = model.State.ToString(); OwnerId = model.OwnerId; OwnerName = model.OwnerName; DueDate = model.DueDate;
        FirstSeenDate = model.FirstSeenDate; LastSeenDate = model.LastSeenDate; ResolvedDate = model.ResolvedDate;
        LastAssessmentId = model.LastAssessmentId; RemediationKind = model.RemediationKind.ToString(); Detail = model.Detail;
        EvidenceJson = Json.Write(model.Evidence); FrameworksJson = Json.Write(model.Frameworks); AdvisoryIdsJson = Json.Write(model.AdvisoryIds);
        Exploited = model.Exploited; ExternalKey = model.ExternalKey; ExternalUrl = model.ExternalUrl; ScenarioId = model.ScenarioId;
        RegressionCount = model.RegressionCount;
        return this;
    }

    public void Patch(FindingEntity target)
    {
        target.Title = Title; target.Category = Category; target.Severity = Severity; target.AssetName = AssetName; target.State = State;
        target.OwnerId = OwnerId; target.OwnerName = OwnerName; target.DueDate = DueDate; target.LastSeenDate = LastSeenDate;
        target.ResolvedDate = ResolvedDate; target.LastAssessmentId = LastAssessmentId; target.RemediationKind = RemediationKind;
        target.Detail = Detail; target.EvidenceJson = EvidenceJson; target.FrameworksJson = FrameworksJson; target.AdvisoryIdsJson = AdvisoryIdsJson;
        target.Exploited = Exploited; target.ExternalKey = ExternalKey; target.ExternalUrl = ExternalUrl; target.RegressionCount = RegressionCount;
    }
}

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

public class ChangeRequestEntity : AuditableEntity
{
    [StringLength(32)] public string Number { get; set; }
    [StringLength(128)] public string FindingId { get; set; }
    [StringLength(128)] public string ControlId { get; set; }
    [StringLength(512)] public string Title { get; set; }
    [StringLength(64)] public string ActionType { get; set; }
    [StringLength(256)] public string TargetName { get; set; }
    [StringLength(64)] public string TargetObjectType { get; set; }
    [StringLength(128)] public string TargetObjectId { get; set; }
    [StringLength(1024)] public string BeforeValue { get; set; }
    [StringLength(1024)] public string AfterValue { get; set; }
    [StringLength(1024)] public string BlastRadius { get; set; }
    [StringLength(2048)] public string Risk { get; set; }
    public int ScoreGain { get; set; }
    [StringLength(32)] public string State { get; set; }
    [StringLength(256)] public string RequestedBy { get; set; }
    [StringLength(256)] public string RequestedVia { get; set; }
    [StringLength(256)] public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public DateTime? AppliedDate { get; set; }
    [StringLength(2048)] public string Reason { get; set; }
    [StringLength(2048)] public string Error { get; set; }
    [StringLength(256)] public string IdempotencyKey { get; set; }

    public ChangeRequest ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Number = Number, FindingId = FindingId, ControlId = ControlId, Title = Title, ActionType = ActionType, TargetName = TargetName,
        TargetObjectType = TargetObjectType, TargetObjectId = TargetObjectId, BeforeValue = BeforeValue, AfterValue = AfterValue,
        BlastRadius = BlastRadius, Risk = Risk, ScoreGain = ScoreGain, State = Enum.Parse<ChangeState>(State),
        RequestedBy = RequestedBy, RequestedVia = RequestedVia, ApprovedBy = ApprovedBy, DecidedDate = DecidedDate,
        AppliedDate = AppliedDate, Reason = Reason, Error = Error, IdempotencyKey = IdempotencyKey,
    };

    public ChangeRequestEntity FromModel(ChangeRequest m)
    {
        Id = m.Id; CreatedBy = m.CreatedBy; CreatedDate = m.CreatedDate; ModifiedBy = m.ModifiedBy; ModifiedDate = m.ModifiedDate;
        Number = m.Number; FindingId = m.FindingId; ControlId = m.ControlId; Title = m.Title; ActionType = m.ActionType;
        TargetName = m.TargetName; TargetObjectType = m.TargetObjectType; TargetObjectId = m.TargetObjectId; BeforeValue = m.BeforeValue;
        AfterValue = m.AfterValue; BlastRadius = m.BlastRadius; Risk = m.Risk; ScoreGain = m.ScoreGain; State = m.State.ToString();
        RequestedBy = m.RequestedBy; RequestedVia = m.RequestedVia; ApprovedBy = m.ApprovedBy; DecidedDate = m.DecidedDate;
        AppliedDate = m.AppliedDate; Reason = m.Reason; Error = m.Error; IdempotencyKey = m.IdempotencyKey;
        return this;
    }
}

public class RiskAcceptanceEntity : AuditableEntity
{
    [StringLength(128)] public string FindingId { get; set; }
    [StringLength(128)] public string ControlId { get; set; }
    [StringLength(512)] public string FindingTitle { get; set; }
    public int Severity { get; set; }
    [StringLength(2048)] public string Reason { get; set; }
    [StringLength(2048)] public string CompensatingControl { get; set; }
    public DateTime ExpiresDate { get; set; }
    [StringLength(32)] public string State { get; set; }
    [StringLength(256)] public string RequestedBy { get; set; }
    [StringLength(256)] public string ApprovedBy { get; set; }
    public DateTime? DecidedDate { get; set; }

    public RiskAcceptance ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        FindingId = FindingId, ControlId = ControlId, FindingTitle = FindingTitle, Severity = (Severity)Severity, Reason = Reason,
        CompensatingControl = CompensatingControl, ExpiresDate = ExpiresDate, State = Enum.Parse<RiskAcceptanceState>(State),
        RequestedBy = RequestedBy, ApprovedBy = ApprovedBy, DecidedDate = DecidedDate,
    };

    public RiskAcceptanceEntity FromModel(RiskAcceptance m)
    {
        Id = m.Id; CreatedBy = m.CreatedBy; CreatedDate = m.CreatedDate; ModifiedBy = m.ModifiedBy; ModifiedDate = m.ModifiedDate;
        FindingId = m.FindingId; ControlId = m.ControlId; FindingTitle = m.FindingTitle; Severity = (int)m.Severity; Reason = m.Reason;
        CompensatingControl = m.CompensatingControl; ExpiresDate = m.ExpiresDate; State = m.State.ToString(); RequestedBy = m.RequestedBy;
        ApprovedBy = m.ApprovedBy; DecidedDate = m.DecidedDate;
        return this;
    }
}

public class RuleSourceEntity : AuditableEntity
{
    [StringLength(256)] public string Name { get; set; }
    [StringLength(32)] public string Kind { get; set; }
    [StringLength(1024)] public string Location { get; set; }
    [StringLength(512)] public string Path { get; set; }
    [StringLength(128)] public string Ref { get; set; }
    /// <summary>Token protected with ASP.NET Core Data Protection; never returned by the API.</summary>
    public string ProtectedToken { get; set; }
    public bool Enabled { get; set; }
    public bool AutoActivate { get; set; }
    public int Priority { get; set; }
    public bool IsSystem { get; set; }
    public DateTime? LastCheckedDate { get; set; }
    [StringLength(2048)] public string LastStatus { get; set; }
    public bool LastCheckSucceeded { get; set; }
    /// <summary>Who last saved the source's settings. ModifiedBy can't be used for four eyes: every check saves the row
    /// and the platform then stamps the check's account (a background job or whoever pressed Check now) on it.</summary>
    [StringLength(256)] public string ConfiguredBy { get; set; }

    public RuleSource ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Name = Name, Kind = Enum.Parse<RuleSourceKind>(Kind), Location = Location, Path = Path, Ref = Ref,
        HasToken = !string.IsNullOrEmpty(ProtectedToken), Enabled = Enabled, AutoActivate = AutoActivate, Priority = Priority,
        IsSystem = IsSystem, LastCheckedDate = LastCheckedDate, LastStatus = LastStatus, LastCheckSucceeded = LastCheckSucceeded,
        ConfiguredBy = ConfiguredBy ?? CreatedBy,
    };
}

public class RulePackVersionEntity : AuditableEntity
{
    [StringLength(128)] public string SourceId { get; set; }
    [StringLength(256)] public string SourceName { get; set; }
    [StringLength(128)] public string PackId { get; set; }
    [StringLength(64)] public string Version { get; set; }
    [StringLength(512)] public string Title { get; set; }
    [StringLength(256)] public string Publisher { get; set; }
    [StringLength(128)] public string Sha256 { get; set; }
    [StringLength(32)] public string State { get; set; }
    public int ControlCount { get; set; }
    public string Content { get; set; }
    public string DiffJson { get; set; }
    public DateTime? ActivatedDate { get; set; }
    [StringLength(256)] public string ActivatedBy { get; set; }
    [StringLength(2048)] public string RejectReason { get; set; }

    public RulePackVersion ToModel(bool includeContent) => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        SourceId = SourceId, SourceName = SourceName, PackId = PackId, Version = Version, Title = Title, Publisher = Publisher,
        Sha256 = Sha256, State = Enum.Parse<RulePackState>(State), ControlCount = ControlCount,
        Content = includeContent ? Content : null,
        Diff = string.IsNullOrEmpty(DiffJson) ? null : Json.Read<PackDiff>(DiffJson),
        ActivatedDate = ActivatedDate, ActivatedBy = ActivatedBy, RejectReason = RejectReason,
    };
}

public class AdvisoryEntity : Entity
{
    [StringLength(128)] public string SourceId { get; set; }
    [StringLength(1024)] public string Summary { get; set; }
    public string Details { get; set; }
    public int Severity { get; set; }
    [StringLength(256)] public string PackageName { get; set; }
    [StringLength(64)] public string Introduced { get; set; }
    [StringLength(64)] public string Fixed { get; set; }
    public string AliasesJson { get; set; }
    public bool Exploited { get; set; }
    public DateTime? PublishedDate { get; set; }
    [StringLength(1024)] public string Url { get; set; }

    public Advisory ToModel() => new()
    {
        Id = Id, SourceId = SourceId, Summary = Summary, Details = Details, Severity = (Severity)Severity, PackageName = PackageName,
        Introduced = Introduced, Fixed = Fixed, Aliases = Json.Read<List<string>>(AliasesJson), Exploited = Exploited,
        PublishedDate = PublishedDate, Url = Url,
    };

    public static AdvisoryEntity FromModel(Advisory m) => new()
    {
        Id = m.Id, SourceId = m.SourceId, Summary = m.Summary, Details = m.Details, Severity = (int)m.Severity, PackageName = m.PackageName,
        Introduced = m.Introduced, Fixed = m.Fixed, AliasesJson = Json.Write(m.Aliases), Exploited = m.Exploited,
        PublishedDate = m.PublishedDate, Url = m.Url,
    };
}

public class ProfileEntity : AuditableEntity
{
    [StringLength(256)] public string Name { get; set; }
    public bool IsDefault { get; set; }
    public string OverridesJson { get; set; }
    public string SlaJson { get; set; }

    public Profile ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Name = Name, IsDefault = IsDefault, Overrides = Json.Read<List<ProfileOverride>>(OverridesJson),
        SlaDays = string.IsNullOrEmpty(SlaJson) ? new Profile().SlaDays : Json.Read<Dictionary<string, int>>(SlaJson),
    };
}

public class EvidencePackEntity : AuditableEntity
{
    [StringLength(64)] public string Framework { get; set; }
    public DateTime PeriodFrom { get; set; }
    public DateTime PeriodTo { get; set; }
    [StringLength(128)] public string Sha256 { get; set; }
    [StringLength(128)] public string PreviousSha256 { get; set; }
    public int ControlCount { get; set; }
    public int PassingControls { get; set; }
    public int Findings { get; set; }
    public int Exceptions { get; set; }
    public string Content { get; set; }

    public EvidencePack ToModel(bool includeContent) => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        Framework = Framework, PeriodFrom = PeriodFrom, PeriodTo = PeriodTo, Sha256 = Sha256, PreviousSha256 = PreviousSha256,
        ControlCount = ControlCount, PassingControls = PassingControls, Findings = Findings, Exceptions = Exceptions,
        Content = includeContent ? Content : null,
    };
}

public class UxEventEntity : Entity
{
    [StringLength(128)] public string SessionId { get; set; }
    [StringLength(256)] public string UserName { get; set; }
    [StringLength(64)] public string Persona { get; set; }
    [StringLength(32)] public string TaskId { get; set; }
    [StringLength(64)] public string Iteration { get; set; }
    [StringLength(128)] public string ScenarioId { get; set; }
    [StringLength(32)] public string Device { get; set; }
    [StringLength(32)] public string Channel { get; set; }
    [StringLength(32)] public string Type { get; set; }
    [StringLength(512)] public string Target { get; set; }
    public DateTime CreatedDate { get; set; }
}

public class ApproverGrantEntity : AuditableEntity
{
    [StringLength(128)] public string UserId { get; set; }
    [StringLength(256)] public string UserName { get; set; }
    public DateTime ValidUntil { get; set; }
    [StringLength(1024)] public string Reason { get; set; }
    [StringLength(256)] public string GrantedBy { get; set; }
    public DateTime? RevokedDate { get; set; }
    [StringLength(256)] public string RevokedBy { get; set; }

    public ApproverGrant ToModel() => new()
    {
        Id = Id, CreatedBy = CreatedBy, CreatedDate = CreatedDate, ModifiedBy = ModifiedBy, ModifiedDate = ModifiedDate,
        UserId = UserId, UserName = UserName, ValidUntil = ValidUntil, Reason = Reason, GrantedBy = GrantedBy,
        RevokedDate = RevokedDate, RevokedBy = RevokedBy,
    };
}

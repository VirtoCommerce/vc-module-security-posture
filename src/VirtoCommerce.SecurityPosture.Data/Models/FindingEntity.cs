using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Domain;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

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
        model.State = Enum.Parse<FindingState>(State); model.DueDate = DueDate;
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
        State = model.State.ToString(); DueDate = model.DueDate;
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
        target.DueDate = DueDate; target.LastSeenDate = LastSeenDate;
        target.ResolvedDate = ResolvedDate; target.LastAssessmentId = LastAssessmentId; target.RemediationKind = RemediationKind;
        target.Detail = Detail; target.EvidenceJson = EvidenceJson; target.FrameworksJson = FrameworksJson; target.AdvisoryIdsJson = AdvisoryIdsJson;
        target.Exploited = Exploited; target.ExternalKey = ExternalKey; target.ExternalUrl = ExternalUrl; target.RegressionCount = RegressionCount;
    }
}

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Domain;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Models;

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

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class AssessmentService(
    SecurityPostureDbContext db,
    IFactCollector factCollector,
    IControlRegistry controlRegistry,
    IRuleEvaluator evaluator,
    IProfileService profileService,
    IEmulatorService emulator,
    IEventPublisher eventPublisher,
    ISecurityPostureClock clock,
    ILogger<AssessmentService> logger) : IAssessmentService
{
    private static readonly SemaphoreSlim _runLock = new(1, 1);

    public async Task<Assessment> RunAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken = default)
    {
        await _runLock.WaitAsync(cancellationToken);
        try
        {
            return await RunInternalAsync(trigger, triggerKey, userName, cancellationToken);
        }
        finally
        {
            _runLock.Release();
        }
    }

    private async Task<Assessment> RunInternalAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken)
    {
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var now = clock.UtcNow;

        if (!string.IsNullOrEmpty(triggerKey))
        {
            var done = await db.Assessments.AsNoTracking()
                .Where(x => x.TriggerKey == triggerKey && x.ScenarioId == scenarioId && x.State != nameof(AssessmentState.Failed) && x.State != nameof(AssessmentState.Skipped))
                .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync(cancellationToken);
            if (done is not null)
            {
                var skipped = new Assessment
                {
                    Trigger = trigger, TriggerKey = triggerKey, ScenarioId = scenarioId, State = AssessmentState.Skipped,
                    StartedDate = now, CompletedDate = now, Score = done.Score, CreatedBy = userName, CreatedDate = now,
                    Error = $"Already assessed by {done.Id}.",
                };
                // Not stored: the change watch asks every few minutes, and a row that says "nothing changed" fills the
                // table without telling anyone anything. The caller still learns the run was skipped.
                return skipped;
            }
        }

        var assessment = new Assessment
        {
            Id = Guid.NewGuid().ToString("N"),
            Trigger = trigger, TriggerKey = triggerKey, ScenarioId = scenarioId, State = AssessmentState.Running,
            StartedDate = now, CreatedBy = userName, CreatedDate = now,
        };

        try
        {
            var profile = await profileService.GetDefaultAsync();
            assessment.ProfileId = profile.Id;
            var facts = await factCollector.CollectAsync(scenarioId, cancellationToken);
            assessment.FactsHash = factCollector.Hash(facts);
            var controls = await controlRegistry.GetActiveControlsAsync();
            var environment = (facts.TryGetValue("installation", out var inst) && inst is IDictionary<string, object> i && i.TryGetValue("environment", out var e) ? e as string : null) ?? "Production";
            var modules = facts.TryGetValue("modules", out var m) && m is IDictionary<string, object> mods ? mods : new Dictionary<string, object>();
            var advisories = await LoadAdvisoriesAsync(scenarioId);
            // An emulated finding stays fixed after its change was applied, also after a restart: the change requests say so.
            var emulatedFixes = string.IsNullOrEmpty(scenarioId)
                ? new HashSet<string>()
                : (await (from c in db.ChangeRequests.AsNoTracking()
                          join f in db.Findings.AsNoTracking() on c.FindingId equals f.Id
                          where f.ScenarioId == scenarioId && (c.State == nameof(ChangeState.Applied) || c.State == nameof(ChangeState.Verified))
                          select f.ControlId + "|" + f.AssetKey).ToListAsync(cancellationToken)).ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var control in controls)
            {
                var ov = profile.Overrides.FirstOrDefault(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase));
                if (ov?.Enabled == false)
                {
                    assessment.Results.Add(new CheckResult { ControlId = control.Id, AssetType = control.AppliesTo.Asset, AssetKey = "installation", AssetName = "Installation", Outcome = CheckOutcome.Disabled, Detail = ov.Reason });
                    continue;
                }
                if (control.AppliesTo.Environments is { Count: > 0 } envs && !envs.Contains(environment, StringComparer.OrdinalIgnoreCase))
                {
                    assessment.Results.Add(new CheckResult { ControlId = control.Id, AssetType = control.AppliesTo.Asset, AssetKey = "installation", AssetName = "Installation", Outcome = CheckOutcome.NotApplicable, Detail = $"Applies to {string.Join(", ", envs)}; this installation runs in {environment}." });
                    continue;
                }
                if (!string.IsNullOrEmpty(control.AppliesTo.WhenModule) && !modules.ContainsKey(control.AppliesTo.WhenModule))
                {
                    assessment.Results.Add(new CheckResult { ControlId = control.Id, AssetType = control.AppliesTo.Asset, AssetKey = "installation", AssetName = "Installation", Outcome = CheckOutcome.NotApplicable, Detail = $"{control.AppliesTo.WhenModule} is not installed." });
                    continue;
                }
                var results = control.Check.Kind == "advisory"
                    ? AdvisoryMatcher.Match(control, facts, advisories)
                    : evaluator.Evaluate(control, facts, ov);
                foreach (var r in results)
                {
                    if (r.Outcome == CheckOutcome.Fail && !string.IsNullOrEmpty(scenarioId) &&
                        (emulatedFixes.Contains($"{r.ControlId}|{r.AssetKey}") || emulator.IsFixed(scenarioId, r.ControlId, r.AssetKey)))
                    {
                        r.Outcome = CheckOutcome.Pass;
                        r.Detail = "Fixed in the emulator by an approved change.";
                    }
                    assessment.Results.Add(r);
                }
            }

            ScoreCalculator.Apply(assessment, controls, profile);

            // Platform jobs change settings all the time (the indexing job does so on every run) and the facts can differ in values
            // no control looks at. A change run that gives every control the same outcome as the last stored run tells nobody
            // anything: it is not stored. The last run takes the new facts hash, so the change watch doesn't ask again.
            if (trigger == AssessmentTriggers.Change)
            {
                var previous = await db.Assessments
                    .Where(x => x.ScenarioId == scenarioId && (x.State == nameof(AssessmentState.Completed) || x.State == nameof(AssessmentState.CompletedWithErrors)))
                    .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync(cancellationToken);
                var awaitingVerification = await db.Findings.AnyAsync(x => x.ScenarioId == scenarioId && x.State == nameof(FindingState.Fixed), cancellationToken);
                if (previous is not null && !awaitingVerification && previous.Score == assessment.Score &&
                    OutcomeSignature(previous.ToModel(new Assessment()).Results) == OutcomeSignature(assessment.Results))
                {
                    previous.FactsHash = assessment.FactsHash;
                    await db.SaveChangesAsync(cancellationToken);
                    assessment.Id = previous.Id;
                    assessment.State = AssessmentState.Skipped;
                    assessment.CompletedDate = clock.UtcNow;
                    assessment.Error = $"No control changed outcome since {previous.Id}.";
                    return assessment;
                }
            }

            await UpsertFindingsAsync(assessment, controls, profile, advisories, scenarioId, userName);
            assessment.State = assessment.Errors > 0 ? AssessmentState.CompletedWithErrors : AssessmentState.Completed;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Security Posture: assessment failed");
            // the failed inserts and updates are still tracked: saving the Failed assessment would replay them and fail again,
            // and the failure would never be stored
            db.ChangeTracker.Clear();
            assessment.State = AssessmentState.Failed;
            assessment.Error = ex.Message;
        }

        assessment.CompletedDate = clock.UtcNow;
        await SaveNewAsync(assessment);
        await eventPublisher.Publish(new AssessmentCompletedEvent(assessment));
        return assessment;
    }

    private async Task<IList<Advisory>> LoadAdvisoriesAsync(string scenarioId)
    {
        var list = (await db.Advisories.AsNoTracking().ToListAsync()).Select(x => x.ToModel()).ToList();
        if (!string.IsNullOrEmpty(scenarioId))
        {
            var scenario = emulator.GetScenario(scenarioId);
            if (scenario?.Facts.TryGetValue("_advisories", out var adv) == true && adv is IEnumerable<object> items)
            {
                foreach (var item in items.OfType<IDictionary<string, object>>())
                {
                    list.Add(new Advisory
                    {
                        Id = item["id"]?.ToString(), Summary = item["summary"]?.ToString(), PackageName = item["packageName"]?.ToString(),
                        Introduced = item.TryGetValue("introduced", out var intro) ? intro?.ToString() : null,
                        Fixed = item.TryGetValue("fixed", out var fx) ? fx?.ToString() : null,
                        Severity = Enum.TryParse<Severity>(item.TryGetValue("severity", out var sv) ? sv?.ToString() : "High", true, out var sev) ? sev : Severity.High,
                        Exploited = item.TryGetValue("exploited", out var ex) && ex is true,
                        SourceId = "emulator",
                    });
                }
            }
        }
        return list;
    }

    private async Task UpsertFindingsAsync(Assessment assessment, IList<Control> controls, Profile profile, IList<Advisory> advisories, string scenarioId, string userName)
    {
        var now = clock.UtcNow;
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var existing = await db.Findings.Where(x => x.ScenarioId == scenarioId).ToListAsync();
        var byFingerprint = existing.ToDictionary(x => x.Fingerprint, StringComparer.OrdinalIgnoreCase);
        var evaluated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var events = new List<(Finding Finding, FindingState? From)>();

        foreach (var result in assessment.Results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail))
        {
            var fingerprint = $"{result.ControlId}|{result.AssetType}|{result.AssetKey}";
            evaluated.Add(fingerprint);
            if (!controlMap.TryGetValue(result.ControlId, out var control)) continue;
            byFingerprint.TryGetValue(fingerprint, out var entity);

            if (result.Outcome == CheckOutcome.Fail)
            {
                var severity = result.Evidence.TryGetValue("advisory.severity", out var advSeverity) && Enum.TryParse<Severity>(advSeverity?.ToString(), true, out var parsed)
                    ? parsed : ScoreCalculator.EffectiveSeverity(control, profile);
                if (entity is null)
                {
                    var finding = new Finding
                    {
                        Id = Guid.NewGuid().ToString("N"), Fingerprint = fingerprint, ControlId = control.Id, Title = control.Title,
                        Category = control.Category, Severity = severity, AssetType = result.AssetType, AssetKey = result.AssetKey,
                        AssetName = result.AssetName, State = FindingState.Open, FirstSeenDate = now, LastSeenDate = now,
                        DueDate = now.AddDays(SlaDays(profile, severity)), LastAssessmentId = assessment.Id,
                        RemediationKind = control.Remediation.GetKind(), Detail = result.Detail, Evidence = result.Evidence,
                        Frameworks = control.Frameworks, ScenarioId = scenarioId, CreatedBy = userName, CreatedDate = now,
                        AdvisoryIds = result.Evidence.TryGetValue("advisory.ids", out var ids) ? ids.ToString().Split(", ").ToList() : [],
                        Exploited = result.Evidence.TryGetValue("advisory.exploited", out var expl) && expl is true,
                    };
                    var newEntity = new FindingEntity().FromModel(finding, new PrimaryKeyResolvingMap());
                    db.Findings.Add(newEntity);
                    byFingerprint[fingerprint] = newEntity;
                    assessment.OpenedFindings++;
                    events.Add((finding, null));
                    db.FindingEvents.Add(NewEvent(finding.Id, "Opened", null, FindingState.Open, "Security Posture", ActorType.System, $"First seen by assessment ({assessment.Trigger})."));
                }
                else
                {
                    var state = Enum.Parse<FindingState>(entity.State);
                    var changed = state is FindingState.Resolved ? EvidenceChange.Describe(entity.EvidenceJson, result.Evidence) : null;
                    entity.LastSeenDate = now;
                    entity.LastAssessmentId = assessment.Id;
                    entity.EvidenceJson = Models.Json.Write(result.Evidence);
                    // advisories can be re-keyed or added between runs; keep the links of the finding current
                    if (result.Evidence.TryGetValue("advisory.ids", out var currentIds))
                    {
                        entity.AdvisoryIdsJson = Models.Json.Write(currentIds.ToString().Split(", ").ToList());
                        entity.Exploited = result.Evidence.TryGetValue("advisory.exploited", out var exploitedNow) && exploitedNow is true;
                    }
                    entity.Detail = result.Detail;
                    entity.Title = control.Title;
                    entity.Severity = (int)severity;
                    if (state is FindingState.Resolved)
                    {
                        entity.State = nameof(FindingState.Regressed);
                        entity.RegressionCount++;
                        entity.ResolvedDate = null;
                        entity.DueDate = now.AddDays(SlaDays(profile, severity));
                        assessment.RegressedFindings++;
                        events.Add((entity.ToModel(new Finding()), state));
                        db.FindingEvents.Add(NewEvent(entity.Id, "Regressed", state, FindingState.Regressed, "Security Posture", ActorType.System,
                            string.IsNullOrEmpty(changed) ? "The check fails again." : $"The check fails again: {changed}."));
                    }
                    else if (state is FindingState.Fixed)
                    {
                        entity.State = nameof(FindingState.InProgress);
                        db.FindingEvents.Add(NewEvent(entity.Id, "VerifyFailed", state, FindingState.InProgress, "Security Posture", ActorType.System, "The fix was applied, but the check still fails."));
                    }
                    else if (state is FindingState.FalsePositive && entity.DueDate is { } reviewDate && reviewDate <= now)
                    {
                        // a false positive holds until its review date; after it, a check that still fails counts again
                        entity.State = nameof(FindingState.Open);
                        entity.DueDate = now.AddDays(SlaDays(profile, severity));
                        events.Add((entity.ToModel(new Finding()), state));
                        db.FindingEvents.Add(NewEvent(entity.Id, "FalsePositiveExpired", state, FindingState.Open, "Security Posture", ActorType.System,
                            $"The false positive expired on {reviewDate:yyyy-MM-dd}; the check still fails."));
                    }
                }
            }
            else if (entity is not null)
            {
                var state = Enum.Parse<FindingState>(entity.State);
                if (state is FindingState.Open or FindingState.InProgress or FindingState.FixProposed or FindingState.Fixed or FindingState.Regressed)
                {
                    entity.State = nameof(FindingState.Resolved);
                    entity.ResolvedDate = now;
                    entity.LastSeenDate = now;
                    entity.LastAssessmentId = assessment.Id;
                    // the passing values, so a later regression can say what changed
                    entity.EvidenceJson = Models.Json.Write(result.Evidence);
                    assessment.ResolvedFindings++;
                    events.Add((entity.ToModel(new Finding()), state));
                    db.FindingEvents.Add(NewEvent(entity.Id, "Resolved", state, FindingState.Resolved, "Security Posture", ActorType.System, "The check passes."));
                }
            }
        }

        // An open finding of an evaluated control whose asset no longer fails (key deleted, package updated) is resolved too.
        var evaluatedControls = assessment.Results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail)
            .Select(r => r.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var failing = assessment.Results.Where(r => r.Outcome == CheckOutcome.Fail)
            .Select(r => $"{r.ControlId}|{r.AssetType}|{r.AssetKey}").ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var entity in existing.Where(x => evaluatedControls.Contains(x.ControlId) && !failing.Contains(x.Fingerprint)))
        {
            var state = Enum.Parse<FindingState>(entity.State);
            if (state is not (FindingState.Open or FindingState.InProgress or FindingState.FixProposed or FindingState.Fixed or FindingState.Regressed)) continue;
            entity.State = nameof(FindingState.Resolved);
            entity.ResolvedDate = now;
            entity.LastAssessmentId = assessment.Id;
            assessment.ResolvedFindings++;
            events.Add((entity.ToModel(new Finding()), state));
            db.FindingEvents.Add(NewEvent(entity.Id, "Resolved", state, FindingState.Resolved, "Security Posture", ActorType.System, "The asset no longer fails the check."));
        }

        // A control that is no longer active (its pack or source was removed) can't be checked any more: close its open
        // findings instead of leaving them open forever. Imported findings come from outside and stay as they are.
        if (controlMap.Count > 0)
        {
            foreach (var entity in existing.Where(x => !controlMap.ContainsKey(x.ControlId) && !x.Fingerprint.StartsWith("import|", StringComparison.OrdinalIgnoreCase)))
            {
                var state = Enum.Parse<FindingState>(entity.State);
                if (state is not (FindingState.Open or FindingState.InProgress or FindingState.FixProposed or FindingState.Fixed or FindingState.Regressed)) continue;
                entity.State = nameof(FindingState.Resolved);
                entity.ResolvedDate = now;
                entity.LastAssessmentId = assessment.Id;
                assessment.ResolvedFindings++;
                events.Add((entity.ToModel(new Finding()), state));
                db.FindingEvents.Add(NewEvent(entity.Id, "ControlRemoved", state, FindingState.Resolved, "Security Posture", ActorType.System,
                    $"{entity.ControlId} is no longer an active control, so the finding is closed."));
            }
        }

        await db.SaveChangesAsync();
        foreach (var (finding, from) in events)
        {
            await eventPublisher.Publish(new FindingStateChangedEvent(finding, from));
        }
    }

    /// <summary>What each control concluded for each asset, in a stable order: two runs with the same signature changed nothing.</summary>
    internal static string OutcomeSignature(IEnumerable<CheckResult> results) =>
        string.Join(";", results
            .Select(r => $"{r.ControlId}|{r.AssetType}|{r.AssetKey}|{r.Outcome}")
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase));

    internal static int SlaDays(Profile profile, Severity severity) =>
        // case-insensitive: the API may send the keys camel-cased ("critical")
        profile.SlaDays?.FirstOrDefault(kv => string.Equals(kv.Key, severity.ToString(), StringComparison.OrdinalIgnoreCase)) is { Key: not null } entry ? entry.Value : severity switch
        {
            Severity.Critical => 7,
            Severity.High => 30,
            Severity.Medium => 90,
            _ => 180,
        };

    private FindingEventEntity NewEvent(string findingId, string type, FindingState? from, FindingState? to, string actor, ActorType actorType, string comment) => new()
    {
        Id = Guid.NewGuid().ToString("N"), FindingId = findingId, Type = type, FromState = from?.ToString(), ToState = to?.ToString(),
        Actor = actor, ActorType = actorType.ToString(), Comment = comment, CreatedDate = clock.UtcNow,
    };

    private async Task SaveNewAsync(Assessment assessment)
    {
        assessment.Id ??= Guid.NewGuid().ToString("N");
        db.Assessments.Add(new AssessmentEntity().FromModel(assessment, new PrimaryKeyResolvingMap()));
        await db.SaveChangesAsync();
    }

    public async Task<Assessment> GetAsync(string id, bool withResults)
    {
        var entity = await db.Assessments.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
        if (entity is null) return null;
        var model = entity.ToModel(new Assessment());
        if (!withResults) model.Results = [];
        return model;
    }

    public async Task<GenericSearchResult<Assessment>> SearchAsync(AssessmentSearchCriteria criteria)
    {
        var scenarioId = criteria.ScenarioId ?? await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var query = db.Assessments.AsNoTracking().Where(x => x.ScenarioId == scenarioId);
        if (!string.IsNullOrEmpty(criteria.Trigger)) query = query.Where(x => x.Trigger == criteria.Trigger);
        if (!criteria.IncludeSkipped) query = query.Where(x => x.State != nameof(AssessmentState.Skipped));
        var total = await query.CountAsync();
        var items = await query.OrderByDescending(x => x.CreatedDate).Skip(criteria.Skip).Take(criteria.Take)
            .Select(x => new AssessmentEntity
            {
                Id = x.Id, CreatedBy = x.CreatedBy, CreatedDate = x.CreatedDate, ModifiedBy = x.ModifiedBy, ModifiedDate = x.ModifiedDate,
                ProfileId = x.ProfileId, Trigger = x.Trigger, TriggerKey = x.TriggerKey, ScenarioId = x.ScenarioId, State = x.State,
                StartedDate = x.StartedDate, CompletedDate = x.CompletedDate, Score = x.Score, ScoreByCategoryJson = x.ScoreByCategoryJson,
                Passed = x.Passed, Failed = x.Failed, Errors = x.Errors, NotApplicable = x.NotApplicable, OpenedFindings = x.OpenedFindings,
                ResolvedFindings = x.ResolvedFindings, RegressedFindings = x.RegressedFindings, FactsHash = x.FactsHash, Error = x.Error,
            }).ToListAsync();
        return new GenericSearchResult<Assessment> { TotalCount = total, Results = items.Select(x => x.ToModel(new Assessment())).ToList() };
    }

    public async Task<AssessmentComparison> CompareAsync(string fromId, string toId)
    {
        var to = string.IsNullOrEmpty(toId)
            ? await LatestAsync(0)
            : await GetAsync(toId, true);
        var from = string.IsNullOrEmpty(fromId)
            ? await LatestAsync(1)
            : await GetAsync(fromId, true);
        if (to is null) return null;
        var result = new AssessmentComparison { From = from, To = to, ScoreChange = to.Score - (from?.Score ?? to.Score) };
        var before = (from?.Results ?? []).ToDictionary(r => $"{r.ControlId}|{r.AssetKey}", r => r.Outcome);
        foreach (var r in to.Results)
        {
            before.TryGetValue($"{r.ControlId}|{r.AssetKey}", out var was);
            if (r.Outcome == CheckOutcome.Fail && was != CheckOutcome.Fail) result.NewlyFailing.Add(r);
            if (r.Outcome == CheckOutcome.Pass && was == CheckOutcome.Fail) result.NewlyPassing.Add(r);
        }
        return result;
    }

    private async Task<Assessment> LatestAsync(int skip)
    {
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var id = await db.Assessments.AsNoTracking()
            .Where(x => x.ScenarioId == scenarioId && (x.State == nameof(AssessmentState.Completed) || x.State == nameof(AssessmentState.CompletedWithErrors)))
            .OrderByDescending(x => x.CreatedDate).Skip(skip).Select(x => x.Id).FirstOrDefaultAsync();
        return id is null ? null : await GetAsync(id, true);
    }
}

public static class ScoreCalculator
{
    public static int Points(Severity severity) => severity switch
    {
        Severity.Critical => 10,
        Severity.High => 5,
        Severity.Medium => 2,
        _ => 1,
    };

    public static Severity EffectiveSeverity(Control control, Profile profile)
    {
        var ov = profile?.Overrides.FirstOrDefault(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(ov?.Severity) && Enum.TryParse<Severity>(ov.Severity, true, out var s)) return s;
        return control.Severity == "from-advisory" ? Severity.High : control.GetSeverity();
    }

    /// <summary>A control earns its points when every asset it checks passes. Score = earned / possible, per category and overall.</summary>
    public static void Apply(Assessment assessment, IList<Control> controls, Profile profile)
    {
        var byControl = assessment.Results.GroupBy(r => r.ControlId).ToList();
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        int earned = 0, possible = 0;
        var categories = new Dictionary<string, (int Earned, int Possible)>();
        foreach (var group in byControl)
        {
            var outcomes = group.Select(r => r.Outcome).ToList();
            assessment.Errors += outcomes.Count(o => o == CheckOutcome.Error);
            if (outcomes.All(o => o is CheckOutcome.NotApplicable or CheckOutcome.Disabled))
            {
                assessment.NotApplicable++;
                continue;
            }
            if (!controlMap.TryGetValue(group.Key, out var control)) continue;
            var evaluated = outcomes.Where(o => o is CheckOutcome.Pass or CheckOutcome.Fail).ToList();
            if (evaluated.Count == 0) continue;
            var points = Points(EffectiveSeverity(control, profile));
            var passed = evaluated.All(o => o == CheckOutcome.Pass);
            if (passed) assessment.Passed++; else assessment.Failed++;
            possible += points;
            if (passed) earned += points;
            categories.TryGetValue(control.Category ?? "Other", out var c);
            categories[control.Category ?? "Other"] = (c.Earned + (passed ? points : 0), c.Possible + points);
        }
        assessment.Score = possible == 0 ? 100 : (int)Math.Round(100.0 * earned / possible, MidpointRounding.AwayFromZero);
        assessment.ScoreByCategory = categories.ToDictionary(kv => kv.Key, kv => kv.Value.Possible == 0 ? 100 : (int)Math.Round(100.0 * kv.Value.Earned / kv.Value.Possible, MidpointRounding.AwayFromZero));
    }
}

public static class AdvisoryMatcher
{
    public static IList<CheckResult> Match(Control control, IDictionary<string, object> facts, IList<Advisory> advisories)
    {
        var results = new List<CheckResult>();
        if (!facts.TryGetValue("packages", out var p) || p is not IList<object> packages) return results;
        List<Advisory> Hits(string name, string version) => advisories.Where(a => string.Equals(a.PackageName, name, StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(a.Introduced) || a.Introduced == "0" || RulePackParser.CompareVersions(version, a.Introduced) >= 0)
            && (string.IsNullOrEmpty(a.Fixed) || RulePackParser.CompareVersions(version, a.Fixed) < 0)).ToList();

        foreach (var package in packages.OfType<IDictionary<string, object>>())
        {
            var name = package.TryGetValue("name", out var n) ? n?.ToString() : null;
            var version = package.TryGetValue("version", out var v) ? v?.ToString() : null;
            if (name is null || version is null) continue;
            var owner = package.TryGetValue("module", out var mod) ? mod?.ToString() : null;
            var source = package.TryGetValue("source", out var src) ? src?.ToString() : null;
            var others = package.TryGetValue("otherVersions", out var o) && o is IList<object> list ? list.OfType<IDictionary<string, object>>().ToList() : [];
            var othersText = others.Count == 0 ? null : string.Join(", ", others.Select(x => $"{x["version"]} ({x["module"]})"));

            // Report only vulnerable packages, so the result list stays readable.
            var hits = Hits(name, version);
            if (hits.Count > 0)
            {
                results.Add(Fail(control, name, $"{name} {version}", version, owner, source, othersText, hits, hits.Max(h => h.Severity),
                    string.Join("; ", hits.Select(h => $"{Advisory.DisplayId(h.Id)}: {h.Summary} (fixed in {h.Fixed ?? "no fixed version"})"))));
                continue;
            }
            // a vulnerable copy that a module ships but doesn't run: low, it only runs if the load order changes
            foreach (var shipped in others)
            {
                var shippedVersion = shipped["version"]?.ToString();
                var shippedHits = shippedVersion is null ? [] : Hits(name, shippedVersion);
                if (shippedHits.Count == 0) continue;
                var shippedBy = shipped["module"]?.ToString();
                var rest = others.Where(x => x != shipped).Select(x => $"{x["version"]} ({x["module"]})").ToList();
                results.Add(Fail(control, name, $"{name} {shippedVersion} shipped by {shippedBy}", shippedVersion, shippedBy, "shipped", rest.Count == 0 ? $"{version} runs" : $"{version} runs; also {string.Join(", ", rest)}", shippedHits, Severity.Low,
                    $"{shippedBy} ships {name} {shippedVersion}, which has {string.Join(", ", shippedHits.Select(h => Advisory.DisplayId(h.Id)).Distinct())}; {version} is the version that runs now. Update the module, or remove its copy."));
                break;
            }
        }
        if (results.Count == 0)
        {
            results.Add(new CheckResult
            {
                ControlId = control.Id, AssetType = "package", AssetKey = "all-packages", AssetName = $"{packages.Count} installed packages",
                Outcome = CheckOutcome.Pass, Detail = $"No known vulnerability in {packages.Count} packages ({advisories.Count} advisories checked).",
            });
        }
        return results;
    }

    private static CheckResult Fail(Control control, string name, string assetName, string version, string owner, string source, string othersText,
        List<Advisory> hits, Severity severity, string detail) => new()
    {
        ControlId = control.Id,
        AssetType = "package",
        AssetKey = name,
        AssetName = assetName,
        Outcome = CheckOutcome.Fail,
        Detail = detail,
        Evidence = new Dictionary<string, object>
        {
            ["package"] = name,
            ["installedVersion"] = version,
            ["fixedIn"] = hits.Select(h => h.Fixed).Where(f => f is not null).OrderByDescending(f => f, Comparer<string>.Create(RulePackParser.CompareVersions)).FirstOrDefault(),
            ["advisory.ids"] = string.Join(", ", hits.Select(h => h.Id)),
            ["advisory.severity"] = severity.ToString(),
            ["advisory.exploited"] = hits.Any(h => h.Exploited),
            // the module that brought this version, or platform / runtime
            ["module"] = owner,
            // loaded: runs in the process; deps or file: shipped, not loaded yet; shipped: an older copy next to the one that runs
            ["foundIn"] = source,
            ["otherShippedVersions"] = othersText,
        },
    };
}

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class AssessmentService( // NOSONAR: DI primary constructor; each dependency is used and they don't group naturally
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
    private const string SystemActor = "Security Posture";
    private const string DefaultEnvironment = "Production";
    private const string InstallationAssetKey = "installation";
    private const string InstallationAssetName = "Installation";

    private static readonly SemaphoreSlim _runLock = new(1, 1);

    /// <summary>The states of a finding that is still open: a passing check resolves it.</summary>
    private static readonly FrozenSet<FindingState> _openFindingStates = new[]
    {
        FindingState.Open, FindingState.InProgress, FindingState.FixProposed, FindingState.Fixed, FindingState.Regressed,
    }.ToFrozenSet();

    /// <summary>What a run evaluates the controls with.</summary>
    private sealed record EvaluationContext(
        Profile Profile,
        IDictionary<string, object> Facts,
        string Environment,
        IDictionary<string, object> Modules,
        IList<Advisory> Advisories,
        string ScenarioId,
        HashSet<string> EmulatedFixes);

    /// <summary>The state of one finding update: what the run changes and the events to publish after saving.</summary>
    private sealed class FindingUpdate(Assessment assessment, Profile profile, string scenarioId, string userName, DateTime now, Dictionary<string, FindingEntity> byFingerprint)
    {
        public Assessment Assessment { get; } = assessment;
        public Profile Profile { get; } = profile;
        public string ScenarioId { get; } = scenarioId;
        public string UserName { get; } = userName;
        public DateTime Now { get; } = now;
        public Dictionary<string, FindingEntity> ByFingerprint { get; } = byFingerprint;
        public List<(Finding Finding, FindingState? From)> Events { get; } = [];
    }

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

        var skipped = await FindAlreadyAssessedAsync(trigger, triggerKey, scenarioId, userName, now, cancellationToken);
        if (skipped is not null)
        {
            // Not stored: the change watch asks every few minutes, and a row that says "nothing changed" fills the
            // table without telling anyone anything. The caller still learns the run was skipped.
            return skipped;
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
            var context = new EvaluationContext(
                profile,
                facts,
                GetEnvironment(facts),
                GetModules(facts),
                await LoadAdvisoriesAsync(scenarioId),
                scenarioId,
                await LoadEmulatedFixesAsync(scenarioId, cancellationToken));

            foreach (var result in controls.SelectMany(control => EvaluateControl(control, context)))
            {
                assessment.Results.Add(result);
            }

            ScoreCalculator.Apply(assessment, controls, profile);

            if (trigger == AssessmentTriggers.Change && await TrySkipUnchangedAsync(assessment, scenarioId, cancellationToken))
            {
                return assessment;
            }

            await UpsertFindingsAsync(assessment, controls, profile, scenarioId, userName);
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
        await eventPublisher.Publish(new AssessmentCompletedEvent(assessment), CancellationToken.None);
        return assessment;
    }

    /// <summary>A skipped run when the trigger key was already assessed; null when the run should go ahead.</summary>
    private async Task<Assessment> FindAlreadyAssessedAsync(string trigger, string triggerKey, string scenarioId, string userName, DateTime now, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(triggerKey))
        {
            return null;
        }
        var done = await db.Assessments.AsNoTracking()
            .Where(x => x.TriggerKey == triggerKey && x.ScenarioId == scenarioId)
            .Where(x => x.State != nameof(AssessmentState.Failed) && x.State != nameof(AssessmentState.Skipped))
            .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync(cancellationToken);
        if (done is null)
        {
            return null;
        }
        return new Assessment
        {
            Trigger = trigger, TriggerKey = triggerKey, ScenarioId = scenarioId, State = AssessmentState.Skipped,
            StartedDate = now, CompletedDate = now, Score = done.Score, CreatedBy = userName, CreatedDate = now,
            Error = $"Already assessed by {done.Id}.",
        };
    }

    private static string GetEnvironment(IDictionary<string, object> facts)
    {
        var environment = facts.TryGetValue("installation", out var inst) && inst is IDictionary<string, object> i && i.TryGetValue("environment", out var e)
            ? e as string
            : null;
        return environment ?? DefaultEnvironment;
    }

    private static IDictionary<string, object> GetModules(IDictionary<string, object> facts) =>
        facts.TryGetValue("modules", out var m) && m is IDictionary<string, object> mods ? mods : new Dictionary<string, object>();

    /// <summary>An emulated finding stays fixed after its change was applied, also after a restart: the change requests say so.</summary>
    private async Task<HashSet<string>> LoadEmulatedFixesAsync(string scenarioId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(scenarioId))
        {
            return [];
        }
        var fixedKeys = await (from c in db.ChangeRequests.AsNoTracking()
                               join f in db.Findings.AsNoTracking() on c.FindingId equals f.Id
                               where f.ScenarioId == scenarioId && (c.State == nameof(ChangeState.Applied) || c.State == nameof(ChangeState.Verified))
                               select f.ControlId + "|" + f.AssetKey).ToListAsync(cancellationToken);
        return fixedKeys.ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private List<CheckResult> EvaluateControl(Control control, EvaluationContext context)
    {
        var ov = context.Profile.Overrides.FirstOrDefault(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase));
        var notEvaluated = GetNotEvaluatedResult(control, ov, context);
        if (notEvaluated is not null)
        {
            return [notEvaluated];
        }
        var results = control.Check.Kind == "advisory"
            ? AdvisoryMatcher.Match(control, context.Facts, context.Advisories)
            : evaluator.Evaluate(control, context.Facts, ov);
        var list = new List<CheckResult>();
        foreach (var r in results)
        {
            ApplyEmulatedFix(r, context);
            list.Add(r);
        }
        return list;
    }

    /// <summary>The result of a control the run doesn't evaluate (turned off, or not applicable here); null when it is evaluated.</summary>
    private static CheckResult GetNotEvaluatedResult(Control control, ProfileOverride ov, EvaluationContext context)
    {
        if (ov?.Enabled == false)
        {
            return InstallationResult(control, CheckOutcome.Disabled, ov.Reason);
        }
        if (control.AppliesTo.Environments is { Count: > 0 } envs && !envs.Contains(context.Environment, StringComparer.OrdinalIgnoreCase))
        {
            return InstallationResult(control, CheckOutcome.NotApplicable,
                $"Applies to {string.Join(", ", envs)}; this installation runs in {context.Environment}.");
        }
        if (!string.IsNullOrEmpty(control.AppliesTo.WhenModule) && !context.Modules.ContainsKey(control.AppliesTo.WhenModule))
        {
            return InstallationResult(control, CheckOutcome.NotApplicable, $"{control.AppliesTo.WhenModule} is not installed.");
        }
        return null;
    }

    private static CheckResult InstallationResult(Control control, CheckOutcome outcome, string detail) => new()
    {
        ControlId = control.Id,
        AssetType = control.AppliesTo.Asset,
        AssetKey = InstallationAssetKey,
        AssetName = InstallationAssetName,
        Outcome = outcome,
        Detail = detail,
    };

    /// <summary>A failure the emulator already fixed with an approved change passes.</summary>
    private void ApplyEmulatedFix(CheckResult result, EvaluationContext context)
    {
        if (result.Outcome != CheckOutcome.Fail || string.IsNullOrEmpty(context.ScenarioId))
        {
            return;
        }
        if (context.EmulatedFixes.Contains($"{result.ControlId}|{result.AssetKey}") || emulator.IsFixed(context.ScenarioId, result.ControlId, result.AssetKey))
        {
            result.Outcome = CheckOutcome.Pass;
            result.Detail = "Fixed in the emulator by an approved change.";
        }
    }

    /// <summary>
    /// Platform jobs change settings all the time (the indexing job does so on every run) and the facts can differ in values
    /// no control looks at. A change run that gives every control the same outcome as the last stored run tells nobody
    /// anything: it is not stored. The last run takes the new facts hash, so the change watch doesn't ask again.
    /// </summary>
    private async Task<bool> TrySkipUnchangedAsync(Assessment assessment, string scenarioId, CancellationToken cancellationToken)
    {
        var previous = await db.Assessments
            .Where(x => x.ScenarioId == scenarioId && (x.State == nameof(AssessmentState.Completed) || x.State == nameof(AssessmentState.CompletedWithErrors)))
            .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync(cancellationToken);
        var awaitingVerification = await db.Findings.AnyAsync(x => x.ScenarioId == scenarioId && x.State == nameof(FindingState.Fixed), cancellationToken);
        if (previous is null || awaitingVerification || previous.Score != assessment.Score)
        {
            return false;
        }
        if (OutcomeSignature(previous.ToModel(new Assessment()).Results) != OutcomeSignature(assessment.Results))
        {
            return false;
        }
        previous.FactsHash = assessment.FactsHash;
        await db.SaveChangesAsync(cancellationToken);
        assessment.Id = previous.Id;
        assessment.State = AssessmentState.Skipped;
        assessment.CompletedDate = clock.UtcNow;
        assessment.Error = $"No control changed outcome since {previous.Id}.";
        return true;
    }

    private async Task<IList<Advisory>> LoadAdvisoriesAsync(string scenarioId)
    {
        var list = (await db.Advisories.AsNoTracking().ToListAsync()).Select(x => x.ToModel()).ToList();
        if (!string.IsNullOrEmpty(scenarioId))
        {
            list.AddRange(GetEmulatedAdvisories(scenarioId));
        }
        return list;
    }

    /// <summary>The advisories a scenario adds to the stored ones (its "_advisories" fact).</summary>
    private List<Advisory> GetEmulatedAdvisories(string scenarioId)
    {
        var scenario = emulator.GetScenario(scenarioId);
        if (scenario?.Facts.TryGetValue("_advisories", out var adv) == true && adv is IEnumerable<object> items)
        {
            return items.OfType<IDictionary<string, object>>().Select(ToEmulatedAdvisory).ToList();
        }
        return [];
    }

    private static Advisory ToEmulatedAdvisory(IDictionary<string, object> item) => new()
    {
        Id = item["id"]?.ToString(),
        Summary = item["summary"]?.ToString(),
        PackageName = item["packageName"]?.ToString(),
        Introduced = OptionalText(item, "introduced"),
        Fixed = OptionalText(item, "fixed"),
        Severity = ParseEmulatedSeverity(item),
        Exploited = item.TryGetValue("exploited", out var ex) && ex is true,
        SourceId = "emulator",
    };

    private static string OptionalText(IDictionary<string, object> item, string key) =>
        item.TryGetValue(key, out var value) ? value?.ToString() : null;

    private static Severity ParseEmulatedSeverity(IDictionary<string, object> item)
    {
        var text = item.TryGetValue("severity", out var sv) ? sv?.ToString() : nameof(Severity.High);
        return Enum.TryParse<Severity>(text, true, out var severity) ? severity : Severity.High;
    }

    private async Task UpsertFindingsAsync(Assessment assessment, IList<Control> controls, Profile profile, string scenarioId, string userName)
    {
        var now = clock.UtcNow;
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var existing = await db.Findings.Where(x => x.ScenarioId == scenarioId).ToListAsync();
        var update = new FindingUpdate(assessment, profile, scenarioId, userName, now, existing.ToDictionary(x => x.Fingerprint, StringComparer.OrdinalIgnoreCase));

        foreach (var result in assessment.Results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail))
        {
            if (controlMap.TryGetValue(result.ControlId, out var control))
            {
                ApplyResult(update, result, control);
            }
        }

        ResolveFindingsOfPassingAssets(update, existing);

        // A control that is no longer active (its pack or source was removed) can't be checked any more: close its open
        // findings instead of leaving them open forever. Imported findings come from outside and stay as they are.
        if (controlMap.Count > 0)
        {
            CloseFindingsOfRemovedControls(update, existing, controlMap);
        }

        await db.SaveChangesAsync();
        foreach (var (finding, from) in update.Events)
        {
            await eventPublisher.Publish(new FindingStateChangedEvent(finding, from));
        }
    }

    private static string Fingerprint(CheckResult result) => $"{result.ControlId}|{result.AssetType}|{result.AssetKey}";

    /// <summary>Opens, updates or resolves the finding of one evaluated (passed or failed) result.</summary>
    private void ApplyResult(FindingUpdate update, CheckResult result, Control control)
    {
        var fingerprint = Fingerprint(result);
        update.ByFingerprint.TryGetValue(fingerprint, out var entity);
        if (result.Outcome == CheckOutcome.Fail)
        {
            var severity = GetFailureSeverity(result, control, update.Profile);
            if (entity is null)
            {
                OpenFinding(update, result, control, fingerprint, severity);
            }
            else
            {
                UpdateFailingFinding(update, entity, result, control, severity);
            }
        }
        else if (entity is not null)
        {
            ResolvePassingFinding(update, entity, result);
        }
    }

    private const int MaxTitleLength = 512;

    private static string Truncate(string title) => title is { Length: > MaxTitleLength } ? title[..MaxTitleLength] : title;

    /// <summary>An advisory failure has the advisory's severity; any other failure has the control's.</summary>
    private static Severity GetFailureSeverity(CheckResult result, Control control, Profile profile) =>
        result.Evidence.TryGetValue("advisory.severity", out var advSeverity) && Enum.TryParse<Severity>(advSeverity?.ToString(), true, out var parsed)
            ? parsed
            : ScoreCalculator.EffectiveSeverity(control, profile);

    private void OpenFinding(FindingUpdate update, CheckResult result, Control control, string fingerprint, Severity severity)
    {
        var now = update.Now;
        var finding = new Finding
        {
            Id = Guid.NewGuid().ToString("N"), Fingerprint = fingerprint, ControlId = control.Id, Title = Truncate(control.FindingTitle(result.AssetName)),
            Category = control.Category, Severity = severity, AssetType = result.AssetType, AssetKey = result.AssetKey,
            AssetName = result.AssetName, State = FindingState.Open, FirstSeenDate = now, LastSeenDate = now,
            DueDate = now.AddDays(SlaDays(update.Profile, severity)), LastAssessmentId = update.Assessment.Id,
            RemediationKind = control.Remediation.GetKind(), Detail = result.Detail, Evidence = result.Evidence,
            Frameworks = control.Frameworks, ScenarioId = update.ScenarioId, CreatedBy = update.UserName, CreatedDate = now,
            AdvisoryIds = result.Evidence.TryGetValue("advisory.ids", out var ids) ? ids.ToString().Split(", ").ToList() : [],
            Exploited = result.Evidence.TryGetValue("advisory.exploited", out var expl) && expl is true,
        };
        var newEntity = new FindingEntity().FromModel(finding, new PrimaryKeyResolvingMap());
        db.Findings.Add(newEntity);
        update.ByFingerprint[fingerprint] = newEntity;
        update.Assessment.OpenedFindings++;
        update.Events.Add((finding, null));
        db.FindingEvents.Add(NewEvent(finding.Id, "Opened", null, FindingState.Open, SystemActor, ActorType.System, $"First seen by assessment ({update.Assessment.Trigger})."));
    }

    private void UpdateFailingFinding(FindingUpdate update, FindingEntity entity, CheckResult result, Control control, Severity severity)
    {
        var state = Enum.Parse<FindingState>(entity.State);
        var changed = state is FindingState.Resolved ? EvidenceChange.Describe(entity.EvidenceJson, result.Evidence) : null;
        entity.LastSeenDate = update.Now;
        entity.LastAssessmentId = update.Assessment.Id;
        entity.EvidenceJson = Models.Json.Write(result.Evidence);
        // advisories can be re-keyed or added between runs; keep the links of the finding current
        if (result.Evidence.TryGetValue("advisory.ids", out var currentIds))
        {
            entity.AdvisoryIdsJson = Models.Json.Write(currentIds.ToString().Split(", ").ToList());
            entity.Exploited = result.Evidence.TryGetValue("advisory.exploited", out var exploitedNow) && exploitedNow is true;
        }
        entity.Detail = result.Detail;
        entity.Title = Truncate(control.FindingTitle(result.AssetName));
        entity.Severity = (int)severity;
        if (state is FindingState.Resolved)
        {
            Regress(update, entity, state, severity, changed);
        }
        else if (state is FindingState.Fixed)
        {
            entity.State = nameof(FindingState.InProgress);
            db.FindingEvents.Add(NewEvent(entity.Id, "VerifyFailed", state, FindingState.InProgress, SystemActor, ActorType.System, "The fix was applied, but the check still fails."));
        }
        else if (state is FindingState.FalsePositive && entity.DueDate is { } reviewDate && reviewDate <= update.Now)
        {
            ReopenExpiredFalsePositive(update, entity, state, severity, reviewDate);
        }
    }

    private void Regress(FindingUpdate update, FindingEntity entity, FindingState state, Severity severity, string changed)
    {
        entity.State = nameof(FindingState.Regressed);
        entity.RegressionCount++;
        entity.ResolvedDate = null;
        entity.DueDate = update.Now.AddDays(SlaDays(update.Profile, severity));
        update.Assessment.RegressedFindings++;
        update.Events.Add((entity.ToModel(new Finding()), state));
        db.FindingEvents.Add(NewEvent(entity.Id, "Regressed", state, FindingState.Regressed, SystemActor, ActorType.System,
            string.IsNullOrEmpty(changed) ? "The check fails again." : $"The check fails again: {changed}."));
    }

    /// <summary>A false positive holds until its review date; after it, a check that still fails counts again.</summary>
    private void ReopenExpiredFalsePositive(FindingUpdate update, FindingEntity entity, FindingState state, Severity severity, DateTime reviewDate)
    {
        entity.State = nameof(FindingState.Open);
        entity.DueDate = update.Now.AddDays(SlaDays(update.Profile, severity));
        update.Events.Add((entity.ToModel(new Finding()), state));
        db.FindingEvents.Add(NewEvent(entity.Id, "FalsePositiveExpired", state, FindingState.Open, SystemActor, ActorType.System,
            $"The false positive expired on {reviewDate:yyyy-MM-dd}; the check still fails."));
    }

    private void ResolvePassingFinding(FindingUpdate update, FindingEntity entity, CheckResult result)
    {
        var state = Enum.Parse<FindingState>(entity.State);
        if (!_openFindingStates.Contains(state))
        {
            return;
        }
        entity.LastSeenDate = update.Now;
        // the passing values, so a later regression can say what changed
        entity.EvidenceJson = Models.Json.Write(result.Evidence);
        Resolve(update, entity, state, "Resolved", "The check passes.");
    }

    /// <summary>An open finding of an evaluated control whose asset no longer fails (key deleted, package updated) is resolved too.</summary>
    private void ResolveFindingsOfPassingAssets(FindingUpdate update, List<FindingEntity> existing)
    {
        var results = update.Assessment.Results;
        var evaluatedControls = results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail)
            .Select(r => r.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var failing = results.Where(r => r.Outcome == CheckOutcome.Fail)
            .Select(Fingerprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var entity in existing.Where(x => evaluatedControls.Contains(x.ControlId) && !failing.Contains(x.Fingerprint)))
        {
            var state = Enum.Parse<FindingState>(entity.State);
            if (_openFindingStates.Contains(state))
            {
                Resolve(update, entity, state, "Resolved", "The asset no longer fails the check.");
            }
        }
    }

    private void CloseFindingsOfRemovedControls(FindingUpdate update, List<FindingEntity> existing, Dictionary<string, Control> controlMap)
    {
        foreach (var entity in existing.Where(x => !controlMap.ContainsKey(x.ControlId) && !FindingService.IsImported(x.Fingerprint)))
        {
            var state = Enum.Parse<FindingState>(entity.State);
            if (_openFindingStates.Contains(state))
            {
                Resolve(update, entity, state, "ControlRemoved", $"{entity.ControlId} is no longer an active control, so the finding is closed.");
            }
        }
    }

    private void Resolve(FindingUpdate update, FindingEntity entity, FindingState state, string eventType, string comment)
    {
        entity.State = nameof(FindingState.Resolved);
        entity.ResolvedDate = update.Now;
        entity.LastAssessmentId = update.Assessment.Id;
        update.Assessment.ResolvedFindings++;
        update.Events.Add((entity.ToModel(new Finding()), state));
        db.FindingEvents.Add(NewEvent(entity.Id, eventType, state, FindingState.Resolved, SystemActor, ActorType.System, comment));
    }

    /// <summary>What each control concluded for each asset, in a stable order: two runs with the same signature changed nothing.</summary>
    internal static string OutcomeSignature(IEnumerable<CheckResult> results) =>
        string.Join(";", results
            .Select(r => $"{r.ControlId}|{r.AssetType}|{r.AssetKey}|{r.Outcome}")
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase));

    internal static int SlaDays(Profile profile, Severity severity) =>
        // case-insensitive: the API may send the keys camel-cased ("critical")
        profile.SlaDays?.FirstOrDefault(kv => string.Equals(kv.Key, severity.ToString(), StringComparison.OrdinalIgnoreCase)) is { Key: not null } entry
            ? entry.Value
            : DefaultSlaDays(severity);

    private static int DefaultSlaDays(Severity severity) => severity switch
    {
        Severity.Critical => Profile.DefaultCriticalSlaDays,
        Severity.High => Profile.DefaultHighSlaDays,
        Severity.Medium => Profile.DefaultMediumSlaDays,
        _ => Profile.DefaultLowSlaDays,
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
        if (entity is null)
        {
            return null;
        }
        var model = entity.ToModel(new Assessment());
        if (!withResults)
        {
            model.Results = [];
        }
        return model;
    }

    public async Task<GenericSearchResult<Assessment>> SearchAsync(AssessmentSearchCriteria criteria)
    {
        var scenarioId = criteria.ScenarioId ?? await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var query = db.Assessments.AsNoTracking().Where(x => x.ScenarioId == scenarioId);
        if (!string.IsNullOrEmpty(criteria.Trigger))
        {
            query = query.Where(x => x.Trigger == criteria.Trigger);
        }
        if (!criteria.IncludeSkipped)
        {
            query = query.Where(x => x.State != nameof(AssessmentState.Skipped));
        }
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
        var to = await GetComparedAsync(toId, 0);
        var from = await GetComparedAsync(fromId, 1);
        if (to is null)
        {
            return null;
        }
        var result = new AssessmentComparison { From = from, To = to, ScoreChange = to.Score - (from?.Score ?? to.Score) };
        var before = (from?.Results ?? []).ToDictionary(r => $"{r.ControlId}|{r.AssetKey}", r => r.Outcome);
        AddOutcomeChanges(result, before, to.Results);
        return result;
    }

    /// <summary>The assessment with the given id, or the latest completed one (skipping as many) when no id is given.</summary>
    private async Task<Assessment> GetComparedAsync(string id, int latestSkip) =>
        string.IsNullOrEmpty(id) ? await LatestAsync(latestSkip) : await GetAsync(id, true);

    private static void AddOutcomeChanges(AssessmentComparison comparison, Dictionary<string, CheckOutcome> before, IEnumerable<CheckResult> results)
    {
        foreach (var r in results)
        {
            before.TryGetValue($"{r.ControlId}|{r.AssetKey}", out var was);
            if (r.Outcome == CheckOutcome.Fail && was != CheckOutcome.Fail)
            {
                comparison.NewlyFailing.Add(r);
            }
            if (r.Outcome == CheckOutcome.Pass && was == CheckOutcome.Fail)
            {
                comparison.NewlyPassing.Add(r);
            }
        }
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
    private const int CriticalPoints = 10;
    private const int HighPoints = 5;
    private const int MediumPoints = 2;
    private const int LowPoints = 1;

    /// <summary>The score when every control passes, or nothing was evaluated.</summary>
    private const int PerfectScore = 100;

    private const string OtherCategory = "Other";

    public static int Points(Severity severity) => severity switch
    {
        Severity.Critical => CriticalPoints,
        Severity.High => HighPoints,
        Severity.Medium => MediumPoints,
        _ => LowPoints,
    };

    public static Severity EffectiveSeverity(Control control, Profile profile)
    {
        var ov = profile?.Overrides.FirstOrDefault(o => string.Equals(o.ControlId, control.Id, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(ov?.Severity) && Enum.TryParse<Severity>(ov.Severity, true, out var s))
        {
            return s;
        }
        return control.Severity == "from-advisory" ? Severity.High : control.GetSeverity();
    }

    /// <summary>A control earns its points when every asset it checks passes. Score = earned / possible, per category and overall.</summary>
    public static void Apply(Assessment assessment, IList<Control> controls, Profile profile)
    {
        var byControl = assessment.Results.GroupBy(r => r.ControlId).ToList();
        var controlMap = controls.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var earned = 0;
        var possible = 0;
        var categories = new Dictionary<string, (int Earned, int Possible)>();
        foreach (var group in byControl)
        {
            if (ScoreControl(assessment, group, controlMap, profile) is not { } scored)
            {
                continue;
            }
            possible += scored.Points;
            if (scored.Passed)
            {
                earned += scored.Points;
            }
            categories.TryGetValue(scored.Category, out var c);
            categories[scored.Category] = (c.Earned + (scored.Passed ? scored.Points : 0), c.Possible + scored.Points);
        }
        assessment.Score = Percent(earned, possible);
        assessment.ScoreByCategory = categories.ToDictionary(kv => kv.Key, kv => Percent(kv.Value.Earned, kv.Value.Possible));
    }

    /// <summary>Counts one control's outcomes on the assessment; null when the control earns no points either way.</summary>
    private static (string Category, int Points, bool Passed)? ScoreControl(
        Assessment assessment, IGrouping<string, CheckResult> group, Dictionary<string, Control> controlMap, Profile profile)
    {
        var outcomes = group.Select(r => r.Outcome).ToList();
        assessment.Errors += outcomes.Count(o => o == CheckOutcome.Error);
        if (outcomes.All(o => o is CheckOutcome.NotApplicable or CheckOutcome.Disabled))
        {
            assessment.NotApplicable++;
            return null;
        }
        if (!controlMap.TryGetValue(group.Key, out var control))
        {
            return null;
        }
        var evaluated = outcomes.Where(o => o is CheckOutcome.Pass or CheckOutcome.Fail).ToList();
        if (evaluated.Count == 0)
        {
            return null;
        }
        var points = Points(EffectiveSeverity(control, profile));
        var passed = evaluated.All(o => o == CheckOutcome.Pass);
        if (passed)
        {
            assessment.Passed++;
        }
        else
        {
            assessment.Failed++;
        }
        return (control.Category ?? OtherCategory, points, passed);
    }

    private static int Percent(int earned, int possible) =>
        possible == 0 ? PerfectScore : (int)Math.Round((double)PerfectScore * earned / possible, MidpointRounding.AwayFromZero);
}

public static class AdvisoryMatcher
{
    /// <summary>An installed package as the facts describe it.</summary>
    private sealed record InstalledPackage(string Name, string Version, string Owner, string Source, List<IDictionary<string, object>> Others, string OthersText);

    /// <summary>The vulnerable copy of a package a failed result is about.</summary>
    private sealed record VulnerableCopy(string Name, string AssetName, string Version, string Owner, string Source, string OthersText);

    public static IList<CheckResult> Match(Control control, IDictionary<string, object> facts, IList<Advisory> advisories)
    {
        var results = new List<CheckResult>();
        if (!facts.TryGetValue("packages", out var p) || p is not IList<object> packages)
        {
            return results;
        }

        foreach (var installed in packages.OfType<IDictionary<string, object>>().Select(ReadPackage).Where(x => x is not null))
        {
            var failure = MatchRunningVersion(control, installed, advisories) ?? MatchShippedCopies(control, installed, advisories);
            if (failure is not null)
            {
                results.Add(failure);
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

    private static InstalledPackage ReadPackage(IDictionary<string, object> package)
    {
        var name = Text(package, "name");
        var version = Text(package, "version");
        if (name is null || version is null)
        {
            return null;
        }
        var others = package.TryGetValue("otherVersions", out var o) && o is IList<object> list ? list.OfType<IDictionary<string, object>>().ToList() : [];
        var othersText = others.Count == 0 ? null : string.Join(", ", others.Select(x => $"{x["version"]} ({x["module"]})"));
        return new InstalledPackage(name, version, Text(package, "module"), Text(package, "source"), others, othersText);
    }

    private static string Text(IDictionary<string, object> values, string key) =>
        values.TryGetValue(key, out var value) ? value?.ToString() : null;

    private static List<Advisory> Hits(IList<Advisory> advisories, string name, string version) =>
        advisories.Where(a => string.Equals(a.PackageName, name, StringComparison.OrdinalIgnoreCase) && IsIntroducedIn(a, version) && IsUnfixedIn(a, version)).ToList();

    private static bool IsIntroducedIn(Advisory advisory, string version) =>
        string.IsNullOrEmpty(advisory.Introduced) || advisory.Introduced == "0" || RulePackParser.CompareVersions(version, advisory.Introduced) >= 0;

    private static bool IsUnfixedIn(Advisory advisory, string version) =>
        string.IsNullOrEmpty(advisory.Fixed) || RulePackParser.CompareVersions(version, advisory.Fixed) < 0;

    /// <summary>Reports only vulnerable packages, so the result list stays readable.</summary>
    private static CheckResult MatchRunningVersion(Control control, InstalledPackage installed, IList<Advisory> advisories)
    {
        var hits = Hits(advisories, installed.Name, installed.Version);
        if (hits.Count == 0)
        {
            return null;
        }
        var copy = new VulnerableCopy(installed.Name, $"{installed.Name} {installed.Version}", installed.Version, installed.Owner, installed.Source, installed.OthersText);
        return Fail(control, copy, hits, hits.Max(h => h.Severity),
            string.Join("; ", hits.Select(h => $"{Advisory.DisplayId(h.Id)}: {h.Summary} (fixed in {h.Fixed ?? "no fixed version"})")));
    }

    /// <summary>A vulnerable copy that a module ships but doesn't run: low, it only runs if the load order changes.</summary>
    private static CheckResult MatchShippedCopies(Control control, InstalledPackage installed, IList<Advisory> advisories)
    {
        var name = installed.Name;
        var version = installed.Version;
        foreach (var shipped in installed.Others)
        {
            var shippedVersion = shipped["version"]?.ToString();
            var shippedHits = shippedVersion is null ? [] : Hits(advisories, name, shippedVersion);
            if (shippedHits.Count == 0)
            {
                continue;
            }
            var shippedBy = shipped["module"]?.ToString();
            var rest = installed.Others.Where(x => x != shipped).Select(x => $"{x["version"]} ({x["module"]})").ToList();
            var othersText = rest.Count == 0 ? $"{version} runs" : $"{version} runs; also {string.Join(", ", rest)}";
            var copy = new VulnerableCopy(name, $"{name} {shippedVersion} shipped by {shippedBy}", shippedVersion, shippedBy, "shipped", othersText);
            return Fail(control, copy, shippedHits, Severity.Low,
                $"{shippedBy} ships {name} {shippedVersion}, which has {string.Join(", ", shippedHits.Select(h => Advisory.DisplayId(h.Id)).Distinct())}; {version} is the version that runs now. Update the module, or remove its copy.");
        }
        return null;
    }

    private static CheckResult Fail(Control control, VulnerableCopy copy, List<Advisory> hits, Severity severity, string detail) => new()
    {
        ControlId = control.Id,
        AssetType = "package",
        AssetKey = copy.Name,
        AssetName = copy.AssetName,
        Outcome = CheckOutcome.Fail,
        Detail = detail,
        Evidence = new Dictionary<string, object>
        {
            ["package"] = copy.Name,
            ["installedVersion"] = copy.Version,
            ["fixedIn"] = hits.Select(h => h.Fixed).Where(f => f is not null).OrderByDescending(f => f, Comparer<string>.Create(RulePackParser.CompareVersions)).FirstOrDefault(),
            ["advisory.ids"] = string.Join(", ", hits.Select(h => h.Id)),
            ["advisory.severity"] = severity.ToString(),
            ["advisory.exploited"] = hits.Any(h => h.Exploited),
            // the module that brought this version, or platform / runtime
            ["module"] = copy.Owner,
            // loaded: runs in the process; deps or file: shipped, not loaded yet; shipped: an older copy next to the one that runs
            ["foundIn"] = copy.Source,
            ["otherShippedVersions"] = copy.OthersText,
        },
    };
}

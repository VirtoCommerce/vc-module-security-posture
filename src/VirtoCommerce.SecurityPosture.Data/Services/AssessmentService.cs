using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.DistributedLock;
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
    IDistributedLock distributedLock,
    ISecurityPostureClock clock,
    ILogger<AssessmentService> logger) : IAssessmentService
{
    private const string SystemActor = "Security Posture";
    private const string DefaultEnvironment = "Production";
    private const string InstallationAssetKey = "installation";
    private const string InstallationAssetName = "Installation";

    /// <summary>One assessment at a time on the whole platform: runs of several instances would open the same findings.</summary>
    public const string RunLockResource = "security-posture:assessment";
    private static readonly TimeSpan RunLockWait = TimeSpan.FromMinutes(5);

    /// <summary>How many finding ids one risk-acceptance lookup takes, well under the parameter limits of SQL Server and PostgreSQL.</summary>
    private const int LookupBatchSize = 500;

    /// <summary>
    /// The states a passing check resolves: the open ones, and an accepted risk, which is no longer needed once the problem is fixed.
    /// A false positive stays as it is.
    /// </summary>
    private static readonly FrozenSet<FindingState> _resolvableStates = new[]
    {
        FindingState.Open, FindingState.InProgress, FindingState.FixProposed, FindingState.Fixed, FindingState.Regressed, FindingState.RiskAccepted,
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
        /// <summary>Findings this run resolved: their approved and pending risk acceptances no longer apply.</summary>
        public List<string> Resolved { get; } = [];
    }

    public async Task<Assessment> RunAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken = default)
    {
        // cluster-wide with Redis, in-process without it; the next run waits for the current one
        IDistributedLockHandle handle;
        try
        {
            handle = await distributedLock.AcquireAsync(RunLockResource, RunLockWait, cancellationToken);
        }
        catch (DistributedLockTimeoutException ex)
        {
            throw new InvalidOperationException(AlreadyRunning, ex);
        }
        catch (DistributedLockUnavailableException ex)
        {
            throw new InvalidOperationException(LockUnavailable, ex);
        }
        await using (handle)
        {
            return await RunInternalAsync(trigger, triggerKey, userName, cancellationToken);
        }
    }

    public const string AlreadyRunning = "Another assessment has been running for several minutes. Try again when it ends.";
    public const string LockUnavailable = "The assessment couldn't start: the lock store (Redis) didn't answer. Try again later.";

    public const string NoActiveRules = "No rule is active yet, so nothing was checked. The scan runs again once the rule packs are loaded.";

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
            if (controls.Count == 0)
            {
                // right after the first start the rule packs may not be loaded yet: such a run checks nothing, and a
                // score of 100 would become the baseline the next scans are compared with
                throw new InvalidOperationException(NoActiveRules);
            }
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

            await UpsertFindingsAsync(assessment, controls, profile, scenarioId, userName, GetControlsWithAllAssets(controls, facts, assessment.Results));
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

    /// <summary>
    /// Rule controls that saw every asset they check this run and checked them without errors, even when there is none
    /// left: the last old API key deactivated, the last unsafe store fixed. Their findings of assets that are gone close.
    /// </summary>
    private static HashSet<string> GetControlsWithAllAssets(IList<Control> controls, IDictionary<string, object> facts, IList<CheckResult> results)
    {
        var notClean = results.Where(r => r.Outcome is not (CheckOutcome.Pass or CheckOutcome.Fail))
            .Select(r => r.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return controls
            .Where(c => c.Check?.Kind != "advisory" && !notClean.Contains(c.Id) && CelRuleEvaluator.HasCompleteAssetList(c, facts))
            .Select(c => c.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private async Task UpsertFindingsAsync(Assessment assessment, IList<Control> controls, Profile profile, string scenarioId, string userName, ISet<string> controlsWithAllAssets)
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

        ResolveFindingsOfPassingAssets(update, existing, controlsWithAllAssets);

        // A control that is no longer active (its pack or source was removed) can't be checked any more: close its open
        // findings instead of leaving them open forever. Imported findings come from outside and stay as they are.
        if (controlMap.Count > 0)
        {
            CloseFindingsOfRemovedControls(update, existing, controlMap);
        }
        await RevokeRiskAcceptancesOfResolvedAsync(update);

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

    /// <summary>
    /// A vulnerable package that one Virto advisory covers takes the advisory's summary, which says what could happen;
    /// any other finding takes the control's problem text.
    /// </summary>
    private static string TitleOf(Control control, CheckResult result) =>
        result.Evidence.TryGetValue("fix.summary", out var summary) && summary is string text && !string.IsNullOrWhiteSpace(text)
            ? $"{text.Trim().TrimEnd('.')} ({result.AssetName})"
            : control.FindingTitle(result.AssetName);

    private static string Truncate(string title) => title is { Length: > MaxTitleLength } ? title[..MaxTitleLength] : title;

    private static Severity GetFailureSeverity(CheckResult result, Control control, Profile profile) =>
        ScoreCalculator.FailureSeverity(result, control, profile);

    private void OpenFinding(FindingUpdate update, CheckResult result, Control control, string fingerprint, Severity severity)
    {
        var now = update.Now;
        var finding = new Finding
        {
            Id = Guid.NewGuid().ToString("N"), Fingerprint = fingerprint, ControlId = control.Id, Title = Truncate(TitleOf(control, result)),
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
        entity.Title = Truncate(TitleOf(control, result));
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
        if (!_resolvableStates.Contains(state))
        {
            return;
        }
        entity.LastSeenDate = update.Now;
        // the passing values, so a later regression can say what changed
        entity.EvidenceJson = Models.Json.Write(result.Evidence);
        Resolve(update, entity, state, "Resolved",
            state is FindingState.RiskAccepted ? "The check passes; the accepted risk is no longer needed." : "The check passes.");
    }

    /// <summary>
    /// An open finding of an evaluated control whose asset no longer fails (key deleted, package updated) is resolved too,
    /// also when the control has no asset left to check.
    /// </summary>
    private void ResolveFindingsOfPassingAssets(FindingUpdate update, List<FindingEntity> existing, ISet<string> controlsWithAllAssets)
    {
        var results = update.Assessment.Results;
        var evaluatedControls = results.Where(r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail)
            .Select(r => r.ControlId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        evaluatedControls.UnionWith(controlsWithAllAssets);
        var failing = results.Where(r => r.Outcome == CheckOutcome.Fail)
            .Select(Fingerprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var entity in existing.Where(x => evaluatedControls.Contains(x.ControlId) && !failing.Contains(x.Fingerprint)))
        {
            var state = Enum.Parse<FindingState>(entity.State);
            if (_resolvableStates.Contains(state))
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
            if (_resolvableStates.Contains(state))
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
        update.Resolved.Add(entity.Id);
        update.Events.Add((entity.ToModel(new Finding()), state));
        db.FindingEvents.Add(NewEvent(entity.Id, eventType, state, FindingState.Resolved, SystemActor, ActorType.System, comment));
    }

    /// <summary>
    /// A resolved finding needs no accepted risk: revokes its approved and pending acceptances, so they don't expire later,
    /// reopen the finding and remind anybody about a problem that is gone.
    /// </summary>
    private async Task RevokeRiskAcceptancesOfResolvedAsync(FindingUpdate update)
    {
        foreach (var batch in update.Resolved.Chunk(LookupBatchSize))
        {
            var risks = await db.RiskAcceptances
                .Where(x => batch.Contains(x.FindingId) && (x.State == nameof(RiskAcceptanceState.Approved) || x.State == nameof(RiskAcceptanceState.Pending)))
                .ToListAsync();
            foreach (var risk in risks)
            {
                risk.State = nameof(RiskAcceptanceState.Revoked);
                risk.ModifiedBy = SystemActor;
                risk.ModifiedDate = update.Now;
            }
        }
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

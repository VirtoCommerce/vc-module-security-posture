using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// The fix, false-positive and import flows against a database: four eyes, rollback only over our own value, no automatic fix
/// from imported data, false positives that expire, and failed assessments that are still stored.
/// </summary>
public class ChangeFlowTests
{
    private const string MfaSetting = "MultiFactorAuthentication.Enabled";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Requester_CannotApproveOwnChange_AnotherApproverCan()
    {
        using var db = NewDb();
        var settings = new FakeSettings { [MfaSetting] = false };
        var changes = NewChangeService(db, settings, new StubAssessments());
        var findingId = await SeedMfaFindingAsync(db);

        var change = await changes.ProposeAsync(new ChangeProposal { FindingId = findingId, Reason = "PCI" }, "alice", "Backoffice");
        Assert.Equal(ChangeState.PendingApproval, change.State);
        Assert.Equal("CR-0001", change.Number);

        var own = await Assert.ThrowsAsync<InvalidOperationException>(() => changes.ApproveAsync(change.Id, "ALICE", null));
        Assert.Contains("another person must approve", own.Message);
        Assert.Equal(false, settings[MfaSetting]);

        var approved = await changes.ApproveAsync(change.Id, "bob", null);
        Assert.Equal(ChangeState.Applied, approved.State);
        Assert.Equal("bob", approved.ApprovedBy);
        Assert.Equal(true, settings[MfaSetting]);
    }

    [Fact]
    public async Task Approve_WhenVerificationThrows_KeepsTheChangeApplied()
    {
        using var db = NewDb();
        var settings = new FakeSettings { [MfaSetting] = false };
        var changes = NewChangeService(db, settings, new StubAssessments { Throw = true });
        var findingId = await SeedMfaFindingAsync(db);
        var change = await changes.ProposeAsync(new ChangeProposal { FindingId = findingId }, "alice", "Backoffice");

        var approved = await changes.ApproveAsync(change.Id, "bob", null);

        Assert.Equal(ChangeState.Applied, approved.State);
        Assert.Equal(nameof(ChangeState.Applied), (await db.ChangeRequests.AsNoTracking().SingleAsync(Ct)).State);
    }

    [Fact]
    public async Task Rollback_IsRefused_WhenTheValueChangedSinceTheChange()
    {
        using var db = NewDb();
        var settings = new FakeSettings { [MfaSetting] = false };
        var changes = NewChangeService(db, settings, new StubAssessments());
        var findingId = await SeedMfaFindingAsync(db);
        var change = await changes.ProposeAsync(new ChangeProposal { FindingId = findingId }, "alice", "Backoffice");
        await changes.ApproveAsync(change.Id, "bob", null);

        // someone else changes the setting after the fix
        settings[MfaSetting] = false;
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => changes.RollbackAsync(change.Id, "bob"));
        Assert.Equal($"The setting has changed since {change.Number} was applied; rollback would overwrite that change.", refused.Message);
        Assert.Equal(nameof(ChangeState.Applied), (await db.ChangeRequests.AsNoTracking().SingleAsync(Ct)).State);

        // the value the change set is back: the rollback restores the earlier value
        settings[MfaSetting] = true;
        var rolledBack = await changes.RollbackAsync(change.Id, "bob");
        Assert.Equal(ChangeState.RolledBack, rolledBack.State);
        Assert.Equal(false, settings[MfaSetting]);
    }

    [Fact]
    public async Task ChangeNumbers_ContinueFromTheHighest()
    {
        using var db = NewDb();
        db.ChangeRequests.Add(new ChangeRequestEntity { Id = "old", Number = "CR-0007", FindingId = "gone", State = nameof(ChangeState.RolledBack), CreatedDate = DateTime.UtcNow });
        await db.SaveChangesAsync(Ct);
        var changes = NewChangeService(db, new FakeSettings { [MfaSetting] = false }, new StubAssessments());
        var findingId = await SeedMfaFindingAsync(db);

        var change = await changes.ProposeAsync(new ChangeProposal { FindingId = findingId }, "alice", "Backoffice");

        Assert.Equal("CR-0008", change.Number);
    }

    [Fact]
    public async Task ImportedFinding_GetsNoAutomaticFix()
    {
        using var db = NewDb();
        var settings = new FakeSettings { [MfaSetting] = false };
        var findings = NewFindingService(db, new TestClock());
        var changes = NewChangeService(db, settings, new StubAssessments());

        var count = await findings.ImportAsync([new Finding
        {
            ExternalKey = "PENTEST-1", ControlId = "vc-mfa-001", Title = "MFA", AssetKey = "attacker-chosen", AssetName = "Store X",
        }], "admin");
        Assert.Equal(1, count);
        var imported = await db.Findings.AsNoTracking().SingleAsync(Ct);
        // an imported id that matches an active control gets a prefix, so it is never taken for that control's finding
        Assert.Equal("IMPORTED:vc-mfa-001", imported.ControlId);

        var preview = await Assert.ThrowsAsync<InvalidOperationException>(() => changes.PreviewAsync(imported.Id));
        Assert.Equal("Imported findings have no automatic fix; follow the guidance.", preview.Message);
        await Assert.ThrowsAsync<InvalidOperationException>(() => changes.ProposeAsync(new ChangeProposal { FindingId = imported.Id }, "alice", "MCP"));
        Assert.Empty(await db.ChangeRequests.ToListAsync(Ct));
        Assert.False((await findings.GetDetailsAsync(imported.Id)).CanAutoFix);
    }

    [Fact]
    public async Task Fix_IsRefused_ForAFindingThatIsNotOpen()
    {
        using var db = NewDb();
        var changes = NewChangeService(db, new FakeSettings { [MfaSetting] = false }, new StubAssessments());
        var findingId = await SeedMfaFindingAsync(db, FindingState.FalsePositive);

        await Assert.ThrowsAsync<InvalidOperationException>(() => changes.PreviewAsync(findingId));
    }

    [Fact]
    public async Task FalsePositive_ExpiresAfterTheReviewDate_AndReopens_WhenTheCheckStillFails()
    {
        using var db = NewDb();
        var clock = new TestClock();
        var assessments = NewAssessmentService(db, new FakeFacts(LoadFacts("example-default-production.json")), clock);
        var findings = NewFindingService(db, clock);

        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        var open = await db.Findings.AsNoTracking().FirstOrDefaultAsync(x => x.State == nameof(FindingState.Open), Ct);
        Assert.NotNull(open);

        var marked = await findings.MarkFalsePositiveAsync(open.Id, "Behind the WAF", "approver");
        Assert.Equal(FindingState.FalsePositive, marked.State);
        Assert.True(marked.DueDate > clock.Peek.AddDays(FindingService.FalsePositiveReviewDays - 1));

        // before the review date the false positive holds
        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        Assert.Equal(nameof(FindingState.FalsePositive), (await db.Findings.AsNoTracking().SingleAsync(x => x.Id == open.Id, Ct)).State);

        clock.Advance(TimeSpan.FromDays(FindingService.FalsePositiveReviewDays + 1));
        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);

        var reopened = await db.Findings.AsNoTracking().SingleAsync(x => x.Id == open.Id, Ct);
        Assert.Equal(nameof(FindingState.Open), reopened.State);
        Assert.True(reopened.DueDate > clock.Peek);
        var expired = await db.FindingEvents.AsNoTracking().SingleAsync(x => x.FindingId == open.Id && x.Type == "FalsePositiveExpired", Ct);
        Assert.StartsWith("The false positive expired on ", expired.Comment);
        Assert.EndsWith("; the check still fails.", expired.Comment);
    }

    [Fact]
    public async Task Reopen_OfARiskAcceptedFinding_RevokesTheAcceptance()
    {
        using var db = NewDb();
        var findings = NewFindingService(db, new TestClock());
        var findingId = await SeedMfaFindingAsync(db, FindingState.RiskAccepted);
        db.RiskAcceptances.Add(new RiskAcceptanceEntity
        {
            Id = "ra1", FindingId = findingId, State = nameof(RiskAcceptanceState.Approved), Reason = "x", RequestedBy = "alice", ApprovedBy = "bob",
            ExpiresDate = DateTime.UtcNow.AddDays(30), CreatedDate = DateTime.UtcNow,
        });
        await db.SaveChangesAsync(Ct);

        var reopened = await findings.ReopenAsync(findingId, null, "carol");

        Assert.Equal(FindingState.Open, reopened.State);
        Assert.Equal(nameof(RiskAcceptanceState.Revoked), (await db.RiskAcceptances.AsNoTracking().SingleAsync(Ct)).State);
    }

    [Fact]
    public async Task PassingCheck_ResolvesARiskAcceptedFinding_AndRevokesItsAcceptances()
    {
        using var db = NewDb();
        var clock = new TestClock();
        var facts = new FakeFacts(LoadFacts("example-default-production.json"));
        var assessments = NewAssessmentService(db, facts, clock);

        var stillFailing = await FailingFingerprintsAsync("example-hardened-production.json");

        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        var fixable = (await db.Findings.Where(x => x.State == nameof(FindingState.Open)).ToListAsync(Ct))
            .Where(x => !stillFailing.Contains(x.Fingerprint)).Take(2).ToList();
        Assert.True(fixable.Count == 2, "the test needs two findings that the hardened facts fix");
        var (accepted, open) = (fixable[0], fixable[1]);
        accepted.State = nameof(FindingState.RiskAccepted);
        db.RiskAcceptances.AddRange(
            NewRisk("approved", accepted.Id, RiskAcceptanceState.Approved),
            NewRisk("pending", open.Id, RiskAcceptanceState.Pending),
            NewRisk("old", accepted.Id, RiskAcceptanceState.Rejected));
        await db.SaveChangesAsync(Ct);
        db.ChangeTracker.Clear();

        // the problems are fixed: the hardened installation passes the checks
        facts.Replace(LoadFacts("example-hardened-production.json"));
        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);

        var resolved = await db.Findings.AsNoTracking().SingleAsync(x => x.Id == accepted.Id, Ct);
        Assert.Equal(nameof(FindingState.Resolved), resolved.State);
        Assert.Equal(nameof(FindingState.Resolved), (await db.Findings.AsNoTracking().SingleAsync(x => x.Id == open.Id, Ct)).State);
        var risks = await db.RiskAcceptances.AsNoTracking().ToDictionaryAsync(x => x.Id, Ct);
        Assert.Equal(nameof(RiskAcceptanceState.Revoked), risks["approved"].State);
        Assert.Equal(nameof(RiskAcceptanceState.Revoked), risks["pending"].State);
        Assert.Equal(nameof(RiskAcceptanceState.Rejected), risks["old"].State);
        var resolvedEvent = await db.FindingEvents.AsNoTracking().SingleAsync(x => x.FindingId == accepted.Id && x.Type == "Resolved", Ct);
        Assert.Equal(nameof(FindingState.RiskAccepted), resolvedEvent.FromState);
        Assert.Equal("The check passes; the accepted risk is no longer needed.", resolvedEvent.Comment);
    }

    [Fact]
    public async Task RiskAcceptance_ForSeveralFindingsOfOneCheck_CreatesOneForEach_OrNone()
    {
        using var db = NewDb();
        var clock = new TestClock();
        var risks = new RiskAcceptanceService(db, new NoEvents(), clock);
        var a = await SeedFindingAsync(db, "VC-API-002", "app-a");
        var b = await SeedFindingAsync(db, "VC-API-002", "app-b");
        var c = await SeedFindingAsync(db, "VC-API-002", "app-c");
        var other = await SeedFindingAsync(db, "VC-IAM-006", "installation");
        var resolved = await SeedFindingAsync(db, "VC-API-002", "app-d", FindingState.Resolved);
        RiskAcceptanceRequest Request(params string[] also) => new()
        {
            FindingId = a, AlsoFindingIds = also, Reason = "Test apps of the platform team", ExpiresDate = clock.Peek.AddDays(30),
        };

        // another check, or a finding that isn't open, refuses the whole request
        await Assert.ThrowsAsync<InvalidOperationException>(() => risks.RequestAsync(Request(b, other), "alice"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => risks.RequestAsync(Request(b, resolved), "alice"));
        Assert.Empty(await db.RiskAcceptances.AsNoTracking().ToListAsync(Ct));

        var first = await risks.RequestAsync(Request(b, c, b), "alice");

        Assert.Equal(a, first.FindingId);
        var created = await db.RiskAcceptances.AsNoTracking().ToListAsync(Ct);
        Assert.Equal(new[] { a, b, c }.Order(), created.Select(x => x.FindingId).Order());
        Assert.All(created, x => Assert.Equal(nameof(RiskAcceptanceState.Pending), x.State));

        // one of them is already waiting: nothing new is created
        var d = await SeedFindingAsync(db, "VC-API-002", "app-e");
        await Assert.ThrowsAsync<InvalidOperationException>(() => risks.RequestAsync(new RiskAcceptanceRequest
        {
            FindingId = d, AlsoFindingIds = [c], Reason = "x", ExpiresDate = clock.Peek.AddDays(30),
        }, "alice"));
        Assert.Equal(3, await db.RiskAcceptances.CountAsync(Ct));
    }

    [Fact]
    public async Task LastFailingAssetGone_ResolvesItsFinding_UnlessTheFactsFailedToCollect()
    {
        using var db = NewDb();
        var facts = LoadFacts("example-default-production.json");
        var fake = new FakeFacts(facts);
        var assessments = NewAssessmentService(db, fake, new TestClock());
        async Task<string> StateOf(string key) =>
            (await db.Findings.AsNoTracking().SingleAsync(x => x.ControlId == "VC-API-001" && x.AssetKey == key, Ct)).State;

        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        Assert.Equal(nameof(FindingState.Open), await StateOf("key-old"));

        // the facts of API keys failed to collect: nothing is known about the keys, the findings stay
        var broken = new Dictionary<string, object>(facts) { ["apiKeys"] = new Dictionary<string, object> { ["error"] = "timeout" } };
        fake.Replace(broken);
        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        Assert.Equal(nameof(FindingState.Open), await StateOf("key-old"));

        // every old key deactivated: no active key is left to check, and their findings close
        var none = new Dictionary<string, object>(facts) { ["apiKeys"] = new List<object>() };
        fake.Replace(none);
        await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        Assert.Equal(nameof(FindingState.Resolved), await StateOf("key-old"));
        Assert.Equal(nameof(FindingState.Resolved), await StateOf("key-erp"));
    }

    [Fact]
    public async Task FailedAssessment_IsStillStored()
    {
        var failing = new FailFindingInserts();
        using var db = NewDb(failing);
        var assessments = NewAssessmentService(db, new FakeFacts(LoadFacts("example-default-production.json")), new TestClock());

        var result = await assessments.RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);

        Assert.True(failing.Failed, "the test needs the findings save to fail");
        Assert.Equal(AssessmentState.Failed, result.State);
        var stored = await db.Assessments.AsNoTracking().SingleAsync(Ct);
        Assert.Equal(nameof(AssessmentState.Failed), stored.State);
        Assert.Empty(await db.Findings.AsNoTracking().ToListAsync(Ct));
    }

    // ---------- helpers ----------

    private static async Task<HashSet<string>> FailingFingerprintsAsync(string factsFile)
    {
        using var db = NewDb();
        await NewAssessmentService(db, new FakeFacts(LoadFacts(factsFile)), new TestClock()).RunAsync(AssessmentTriggers.Manual, null, "admin", Ct);
        return (await db.Findings.AsNoTracking().Where(x => x.State == nameof(FindingState.Open)).Select(x => x.Fingerprint).ToListAsync(Ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private static RiskAcceptanceEntity NewRisk(string id, string findingId, RiskAcceptanceState state) => new()
    {
        Id = id, FindingId = findingId, State = state.ToString(), Reason = "x", RequestedBy = "alice", ApprovedBy = "bob",
        ExpiresDate = DateTime.UtcNow.AddDays(30), CreatedDate = DateTime.UtcNow,
    };

    private static async Task<string> SeedMfaFindingAsync(SecurityPostureDbContext db, FindingState state = FindingState.Open)
    {
        var finding = new Finding
        {
            Id = Guid.NewGuid().ToString("N"), Fingerprint = "VC-MFA-001|installation|installation", ControlId = "VC-MFA-001", Title = "MFA",
            Category = "IdentityAccess", Severity = Severity.High, AssetType = "installation", AssetKey = "installation", AssetName = "Installation",
            State = state, FirstSeenDate = DateTime.UtcNow, LastSeenDate = DateTime.UtcNow, RemediationKind = RemediationKind.Automatic,
            ScenarioId = "", CreatedDate = DateTime.UtcNow,
        };
        db.Findings.Add(new FindingEntity().FromModel(finding, new PrimaryKeyResolvingMap()));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        return finding.Id;
    }

    private static async Task<string> SeedFindingAsync(SecurityPostureDbContext db, string controlId, string assetKey, FindingState state = FindingState.Open)
    {
        var finding = new Finding
        {
            Id = Guid.NewGuid().ToString("N"), Fingerprint = $"{controlId}|asset|{assetKey}", ControlId = controlId, Title = $"{controlId} {assetKey}",
            Category = "ApiIntegrations", Severity = Severity.Critical, AssetType = "asset", AssetKey = assetKey, AssetName = assetKey,
            State = state, FirstSeenDate = DateTime.UtcNow, LastSeenDate = DateTime.UtcNow, RemediationKind = RemediationKind.Guided,
            ScenarioId = "", CreatedDate = DateTime.UtcNow,
        };
        db.Findings.Add(new FindingEntity().FromModel(finding, new PrimaryKeyResolvingMap()));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        return finding.Id;
    }

    private static IDictionary<string, object> LoadFacts(string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "rules", "facts", file)));
        return (IDictionary<string, object>)FactJson.FromElement(doc.RootElement);
    }

    private static SecurityPostureDbContext NewDb(params IInterceptor[] interceptors) =>
        new(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).AddInterceptors(interceptors).Options);

    private static AssessmentService NewAssessmentService(SecurityPostureDbContext db, IFactCollector facts, ISecurityPostureClock clock) =>
        new(db, facts, new BuiltinControls(), new CelRuleEvaluator(), new DefaultProfile(), new NoEmulator(), new NoEvents(), new TestDistributedLock(), clock,
            NullLogger<AssessmentService>.Instance);

    private static FindingService NewFindingService(SecurityPostureDbContext db, ISecurityPostureClock clock) =>
        new(db, new BuiltinControls(), new NoEmulator(), new DefaultProfile(), new NoEvents(), clock);

    private static ChangeRequestService NewChangeService(SecurityPostureDbContext db, ISettingsManager settings, IAssessmentService assessments)
    {
        var services = new ServiceCollection().AddSingleton(assessments).BuildServiceProvider();
        return new ChangeRequestService(db, new BuiltinControls(), services, settings, new NoEmulator(), new NoEvents(), new TestClock(),
            NullLogger<ChangeRequestService>.Instance);
    }

    /// <summary>Fails every save that inserts findings, like a database error in the middle of an assessment; a replay fails too.</summary>
    private sealed class FailFindingInserts : SaveChangesInterceptor
    {
        public bool Failed { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (eventData.Context!.ChangeTracker.Entries<FindingEntity>().Any(e => e.State == EntityState.Added))
            {
                Failed = true;
                throw new DbUpdateException("Simulated database failure.");
            }
            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    private sealed class StubAssessments : IAssessmentService
    {
        public bool Throw { get; init; }

        public Task<Assessment> RunAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken = default) =>
            Throw ? throw new InvalidOperationException("verification failed") : Task.FromResult(new Assessment { State = AssessmentState.Completed });

        public Task<Assessment> GetAsync(string id, bool withResults) => Task.FromResult<Assessment>(null);
        public Task<GenericSearchResult<Assessment>> SearchAsync(AssessmentSearchCriteria criteria) => Task.FromResult(new GenericSearchResult<Assessment>());
        public Task<AssessmentComparison> CompareAsync(string fromId, string toId) => Task.FromResult<AssessmentComparison>(null);
    }

    /// <summary>Global settings in memory; only what the change flow reads and writes.</summary>
    private sealed class FakeSettings : ISettingsManager
    {
        private readonly Dictionary<string, object> _values = new(StringComparer.OrdinalIgnoreCase);

        public object this[string name]
        {
            get => _values[name];
            set => _values[name] = value;
        }

        public Task<ObjectSettingEntry> GetObjectSettingAsync(string name, string objectType = null, string objectId = null) =>
            Task.FromResult(new ObjectSettingEntry
            {
                Name = name, ObjectType = objectType, ObjectId = objectId, ValueType = SettingValueType.Boolean,
                Value = _values.TryGetValue(name, out var v) ? v : null, DefaultValue = false,
            });

        public async Task<IEnumerable<ObjectSettingEntry>> GetObjectSettingsAsync(IEnumerable<string> names, string objectType = null, string objectId = null)
        {
            var result = new List<ObjectSettingEntry>();
            foreach (var name in names) result.Add(await GetObjectSettingAsync(name, objectType, objectId));
            return result;
        }

        public Task SaveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings)
        {
            foreach (var s in objectSettings) _values[s.Name] = s.Value;
            return Task.CompletedTask;
        }

        public Task RemoveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public IEnumerable<SettingDescriptor> AllRegisteredSettings => [];
        public void RegisterSettings(IEnumerable<SettingDescriptor> settings, string moduleId = null) { }
        public void RegisterSettingsForType(IEnumerable<SettingDescriptor> settings, string typeName) { }
        public IEnumerable<SettingDescriptor> GetSettingsForType(string typeName) => [];
        public IDictionary<string, string[]> GetSettingTypeAssignments() => new Dictionary<string, string[]>();
    }

    private sealed class FakeFacts(IDictionary<string, object> facts) : IFactCollector
    {
        private IDictionary<string, object> facts = facts;

        public void Replace(IDictionary<string, object> value) => facts = value;

        public Task<IDictionary<string, object>> CollectAsync(string scenarioId, CancellationToken cancellationToken)
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(facts));
            return Task.FromResult((IDictionary<string, object>)FactJson.FromElement(doc.RootElement));
        }

        public string Hash(IDictionary<string, object> value) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value))));
    }

    private sealed class BuiltinControls : IControlRegistry
    {
        private static readonly IList<Control> _controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;
        public Task<IList<Control>> GetActiveControlsAsync() => Task.FromResult(_controls);
        public Task<Control> GetControlAsync(string controlId) =>
            Task.FromResult(_controls.FirstOrDefault(c => string.Equals(c.Id, controlId, StringComparison.OrdinalIgnoreCase)));
        public void Invalidate() { }
    }

    private sealed class DefaultProfile : IProfileService
    {
        private readonly Profile _profile = new() { Id = "default", Name = "Default", IsDefault = true };
        public Task<Profile> GetDefaultAsync() => Task.FromResult(_profile);
        public Task<Profile> SaveAsync(Profile profile) => Task.FromResult(profile);
    }

    private sealed class NoEmulator : IEmulatorService
    {
        public IList<EmulatorScenario> GetScenarios() => [];
        public EmulatorScenario GetScenario(string id) => null;
        public IDictionary<string, object> GetOverlay(string scenarioId) => null;
        public Task<bool> IsEnabledAsync() => Task.FromResult(false);
        public Task<string> GetActiveScenarioIdAsync() => Task.FromResult<string>(null);
        public Task<Assessment> ActivateAsync(string scenarioId, string userName) => throw new NotSupportedException();
        public Task<Assessment> DeactivateAsync(string userName) => throw new NotSupportedException();
        public void MarkFixed(string scenarioId, string controlId, string assetKey) { }
        public void UnmarkFixed(string scenarioId, string controlId, string assetKey) { }
        public bool IsFixed(string scenarioId, string controlId, string assetKey) => false;
        public Task ResetAsync(string scenarioId) => Task.CompletedTask;
    }

    private sealed class NoEvents : IEventPublisher
    {
        public Task Publish<TEvent>(TEvent @event, CancellationToken cancellationToken = default) where TEvent : IEvent => Task.CompletedTask;
    }

    private sealed class TestClock : ISecurityPostureClock
    {
        private DateTime _now = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        public DateTime UtcNow => _now = _now.AddSeconds(1);
        public DateTime Peek => _now;
        public void Advance(TimeSpan by) => _now = _now.Add(by);
    }
}

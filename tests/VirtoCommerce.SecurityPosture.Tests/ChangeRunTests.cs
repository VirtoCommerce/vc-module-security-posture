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
using Microsoft.Extensions.Logging.Abstractions;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// The real assessment service against a database: platform jobs change settings no control looks at, and those
/// change runs must not fill the history. A change that does move a control must still be stored.
/// </summary>
public class ChangeRunTests
{
    [Fact]
    public async Task ChangeRun_ThatMovesNoControl_IsNotStored_ButARealChangeIs()
    {
        var facts = new FakeFacts(LoadFacts("example-default-production.json"));
        using var db = NewDb();
        var service = NewService(db, facts);

        var first = await service.RunAsync(AssessmentTriggers.Change, "facts:1", "test", TestContext.Current.CancellationToken);
        Assert.Equal(AssessmentState.Completed, first.State);
        Assert.Equal(1, await db.Assessments.CountAsync(TestContext.Current.CancellationToken));

        // like the indexing job: a value no control decides on changes, the facts hash with it
        facts.Current["_volatile"] = "indexed at 13:00";
        var noise = await service.RunAsync(AssessmentTriggers.Change, "facts:2", "system:IndexingJobs.IndexChangesJob", TestContext.Current.CancellationToken);
        Assert.Equal(AssessmentState.Skipped, noise.State);
        Assert.Equal(1, await db.Assessments.CountAsync(TestContext.Current.CancellationToken));
        // the stored run now carries the latest facts, so the change watch doesn't ask again
        Assert.Equal(facts.Hash(facts.Current), (await db.Assessments.SingleAsync(TestContext.Current.CancellationToken)).FactsHash);

        // a real change: MFA is switched off, a control fails that passed before
        var identity = (IDictionary<string, object>)facts.Current["identity"];
        var before = JsonSerializer.Serialize(identity);
        SetFirstBool(identity, flip: true);
        Assert.NotEqual(before, JsonSerializer.Serialize(identity));
        var real = await service.RunAsync(AssessmentTriggers.Change, "facts:3", "admin", TestContext.Current.CancellationToken);

        var changedOutcome = AssessmentService.OutcomeSignature(real.Results) != AssessmentService.OutcomeSignature(first.Results);
        Assert.Equal(changedOutcome ? 2 : 1, await db.Assessments.CountAsync(TestContext.Current.CancellationToken));
        Assert.True(changedOutcome, "flipping an identity setting should change at least one control's outcome");
    }

    [Fact]
    public async Task ManualRun_IsAlwaysStored()
    {
        var facts = new FakeFacts(LoadFacts("example-default-production.json"));
        using var db = NewDb();
        var service = NewService(db, facts);

        await service.RunAsync(AssessmentTriggers.Manual, null, "admin", TestContext.Current.CancellationToken);
        await service.RunAsync(AssessmentTriggers.Manual, null, "admin", TestContext.Current.CancellationToken);

        Assert.Equal(2, await db.Assessments.CountAsync(TestContext.Current.CancellationToken));
    }

    // flips the first boolean found under identity (depth-first), so some identity control changes its outcome
    private static bool SetFirstBool(IDictionary<string, object> node, bool flip)
    {
        foreach (var key in node.Keys.ToList())
        {
            switch (node[key])
            {
                case bool b:
                    node[key] = !b;
                    return true;
                case IDictionary<string, object> child when SetFirstBool(child, flip):
                    return true;
            }
        }
        return false;
    }

    private static IDictionary<string, object> LoadFacts(string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "rules", "facts", file)));
        return (IDictionary<string, object>)FactJson.FromElement(doc.RootElement);
    }

    private static SecurityPostureDbContext NewDb() =>
        new(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);

    private static AssessmentService NewService(SecurityPostureDbContext db, IFactCollector facts) =>
        new(db, facts, new BuiltinControls(), new CelRuleEvaluator(), new DefaultProfile(), new NoEmulator(), new NoEvents(), new FixedClock(),
            NullLogger<AssessmentService>.Instance);

    private sealed class FakeFacts(IDictionary<string, object> facts) : IFactCollector
    {
        public IDictionary<string, object> Current { get; } = facts;

        public Task<IDictionary<string, object>> CollectAsync(string scenarioId, CancellationToken cancellationToken) =>
            Task.FromResult<IDictionary<string, object>>(JsonDeepCopy(Current));

        public string Hash(IDictionary<string, object> facts) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(facts))));

        private static IDictionary<string, object> JsonDeepCopy(IDictionary<string, object> source)
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(source));
            return (IDictionary<string, object>)FactJson.FromElement(doc.RootElement);
        }
    }

    private sealed class BuiltinControls : IControlRegistry
    {
        private readonly IList<Control> _controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;
        public Task<IList<Control>> GetActiveControlsAsync() => Task.FromResult(_controls);
        public Task<Control> GetControlAsync(string controlId) => Task.FromResult(_controls.FirstOrDefault(c => c.Id == controlId));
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

    private sealed class FixedClock : ISecurityPostureClock
    {
        private DateTime _now = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        public DateTime UtcNow => _now = _now.AddSeconds(1);
    }
}

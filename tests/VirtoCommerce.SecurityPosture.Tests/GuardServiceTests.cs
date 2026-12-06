using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using VirtoCommerce.Platform.Core.Caching;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using Xunit;
using GuardSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Guard;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Security Guard against a database: the built-in rules, levels and their fallbacks, break-glass accounts and trusted
/// clients, lockdown, the four-eyes permit flow and the level changes.
/// </summary>
public class GuardServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---------- CEL over the operation context ----------

    [Fact]
    public void Cel_ReadsMapsAndListsOfTheContext()
    {
        var evaluator = new GuardRuleEvaluator(NullLogger<GuardRuleEvaluator>.Instance);
        var variables = GuardRuleEvaluator.ToVariables(new GuardContext
        {
            Operation = GuardOperations.OAuthAppSaving,
            Actor = "alice",
            TargetKey = "erp",
            Old = new Dictionary<string, object> { ["grantTypes"] = new[] { "authorization_code" } },
            New = new Dictionary<string, object>
            {
                ["grantTypes"] = new List<string> { "authorization_code", "client_credentials" },
                ["nested"] = new Dictionary<string, object> { ["flag"] = true, ["count"] = 3 },
            },
        });

        Assert.Equal(("true", null), Normalize(evaluator.Evaluate("\"client_credentials\" in new.grantTypes && !(\"client_credentials\" in old.grantTypes)", variables)));
        Assert.Equal(("true", null), Normalize(evaluator.Evaluate("size(new.grantTypes) == 2 && new.nested.flag == true && new.nested.count > 2", variables)));
        Assert.Equal(("true", null), Normalize(evaluator.Evaluate("op == \"oauthapp.saving\" && actor == \"alice\" && target == \"erp\" && client == \"\"", variables)));
        // a key the operation doesn't send never makes a rule apply
        Assert.False(evaluator.Matches(new GuardRule { Id = "T", When = "new.missing == true" }, variables));
        Assert.False(evaluator.Matches(new GuardRule { Id = "T", When = "this is not CEL" }, variables));
    }

    private static (string, string) Normalize((string Value, string Error) result) => (result.Value?.ToLowerInvariant(), result.Error);

    // ---------- built-in rules ----------

    public static TheoryData<string, string> BuiltinExamples() => new()
    {
        { "VC-GUARD-001", "customer-promoted" },
        { "VC-GUARD-002", "admin-flag" },
        { "VC-GUARD-003", "privileged-role" },
        { "VC-GUARD-004", "privileged-permission" },
        { "VC-GUARD-005", "password-of-other" },
        { "VC-GUARD-006", "two-factor-off" },
        { "VC-GUARD-007", "admin-api-key" },
        { "VC-GUARD-008", "client-credentials" },
        { "VC-GUARD-009", "redirect-uri" },
        { "VC-GUARD-010", "module-install" },
        { "VC-GUARD-011", "security-setting" },
        { "VC-GUARD-012", "impersonation" },
        { "VC-GUARD-013", "backoffice-user-deleted" },
        { "VC-GUARD-014", "guard-setting" },
        { "VC-GUARD-015", "first-break-glass" },
    };

    [Theory]
    [MemberData(nameof(BuiltinExamples))]
    public async Task BuiltinRule_MatchesItsExample(string ruleId, string example)
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 0);

        var decision = await harness.Service.EvaluateAsync(Example(example), Ct);

        Assert.Equal(ruleId, decision.RuleId);
        Assert.Equal(GuardAction.Notify, decision.Action);
    }

    [Theory]
    [InlineData("customer-registration")]
    [InlineData("own-password")]
    [InlineData("harmless-user-edit")]
    [InlineData("role-without-privileged-permission")]
    [InlineData("inactive-api-key")]
    [InlineData("ordinary-setting")]
    public async Task HarmlessChange_MatchesNoRule_AndIsNotRecorded(string example)
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 2);

        var decision = await harness.Service.EvaluateAsync(Example(example), Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Null(decision.RuleId);
        Assert.Null(decision.EventId);
        Assert.Empty(await harness.Db.GuardEvents.ToListAsync(Ct));
    }

    [Fact]
    public void BuiltinPack_IsTheCopyPublishedInRules_AndHasFifteenRules()
    {
        var embedded = RuleSourceServiceReader.Embedded(GuardRuleParser.BuiltinPackFile);
        var published = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "rules", "packs", GuardRuleParser.BuiltinPackFile));
        Assert.Equal(published.ReplaceLineEndings(), embedded.ReplaceLineEndings());

        var rules = GuardRuleParser.ParseBuiltin();
        Assert.Equal(15, rules.Count);
        Assert.All(rules, r => Assert.Equal(GuardRuleParser.BuiltinPackId, r.PackId));
        // the control parser accepts a pack with guards only
        Assert.Empty(Data.Services.RulePackParser.Parse(embedded).Controls);
    }

    [Fact]
    public void ActionFor_FallsBackToTheNearestLowerLevel_ThenNotify()
    {
        var rule = new GuardRule { Actions = new Dictionary<string, GuardAction> { ["1"] = GuardAction.RequireApproval, ["3"] = GuardAction.Block } };

        Assert.Equal(GuardAction.Notify, GuardRuleParser.ActionFor(rule, GuardLevel.Observe));
        Assert.Equal(GuardAction.RequireApproval, GuardRuleParser.ActionFor(rule, GuardLevel.Guarded));
        Assert.Equal(GuardAction.RequireApproval, GuardRuleParser.ActionFor(rule, GuardLevel.Strict));
        Assert.Equal(GuardAction.Block, GuardRuleParser.ActionFor(rule, GuardLevel.Lockdown));
    }

    [Fact]
    public void Parser_RejectsUnknownOperationsAndLevels()
    {
        const string header = "apiVersion: securityposture.virtocommerce.com/v1\nkind: RulePack\nmetadata: { id: org, version: 1.0.0, publisher: Org }\nguards:\n";
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.signin, when: 'true', actions: { \"0\": Notify } }"));
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', actions: { \"4\": Notify } }"));
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', actions: { \"1\": Maybe } }"));
        var rules = GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', actions: { \"2\": Block } }");
        Assert.Equal(GuardAction.Block, rules.Single().Actions["2"]);
    }

    // ---------- levels ----------

    [Theory]
    [InlineData(0, "admin-flag", GuardAction.Notify)]
    [InlineData(1, "admin-flag", GuardAction.RequireApproval)]
    [InlineData(2, "admin-flag", GuardAction.RequireApproval)]
    [InlineData(1, "password-of-other", GuardAction.Notify)]
    [InlineData(2, "password-of-other", GuardAction.RequireApproval)]
    public async Task Level_DecidesTheAction(int level, string example, GuardAction expected)
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, level);

        var decision = await harness.Service.EvaluateAsync(Example(example), Ct);

        Assert.Equal(expected, decision.Action);
        var stored = await harness.Db.GuardEvents.SingleAsync(Ct);
        Assert.Equal(expected.ToString(), stored.Action);
        Assert.Equal(level, stored.Level);
        Assert.Single(harness.Events.OfType<GuardDecisionEvent>());
    }

    [Fact]
    public async Task AfterTheFact_IsOnlyRecorded_NeverCreatesARequest()
    {
        using var harness = new GuardHarness();
        var context = Example("admin-flag");
        context.AfterTheFact = true;

        var decision = await harness.Service.EvaluateAsync(context, Ct);

        Assert.Equal(GuardAction.Notify, decision.Action);
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
        Assert.True((await harness.Db.GuardEvents.SingleAsync(Ct)).AfterTheFact);
    }

    // ---------- who is let through ----------

    [Fact]
    public async Task BreakGlass_IsAllowed_AndRecordedWithTheReason()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.BreakGlassUsers, "ops-admin, other");
        var context = Example("admin-flag");
        context.Actor = "OPS-ADMIN";

        var decision = await harness.Service.EvaluateAsync(context, Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        var stored = await harness.Db.GuardEvents.SingleAsync(Ct);
        Assert.Equal(GuardService.ReasonBreakGlass, stored.Reason);
        Assert.Equal("VC-GUARD-002", stored.RuleId);
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
    }

    [Fact]
    public async Task TrustedClient_IsAllowedBelowLockdown_ButNotInLockdown()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.TrustedClients, "erp-sync");
        var context = Example("admin-flag");
        context.Client = "erp-sync";

        var allowed = await harness.Service.EvaluateAsync(context, Ct);
        Assert.Equal(GuardAction.Allow, allowed.Action);
        Assert.Equal(GuardService.ReasonTrustedClient, (await harness.Db.GuardEvents.SingleAsync(Ct)).Reason);

        harness.Settings.Set(GuardSettings.Level, 3);
        var blocked = await harness.Service.EvaluateAsync(context, Ct);
        Assert.Equal(GuardAction.Block, blocked.Action);
    }

    // ---------- lockdown ----------

    [Fact]
    public async Task Lockdown_BlocksEveryOperation_AndSignInOfAllButBreakGlass()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.BreakGlassUsers, "ops-admin");
        harness.Settings.Set(GuardSettings.Level, 3);
        harness.Settings.Set(GuardSettings.LockdownUntil, harness.Clock.Peek.AddHours(5));

        var matching = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        var notMatching = await harness.Service.EvaluateAsync(Example("harmless-user-edit"), Ct);
        var signIn = await harness.Service.EvaluateAsync(SignIn("alice"), Ct);
        var breakGlassSignIn = await harness.Service.EvaluateAsync(SignIn("ops-admin"), Ct);

        Assert.Equal(GuardAction.Block, matching.Action);
        Assert.Equal(GuardAction.Block, notMatching.Action);
        Assert.Equal(GuardAction.Block, signIn.Action);
        Assert.StartsWith("Blocked: the installation is in lockdown until 2026-12-01 17:00 UTC", signIn.Message);
        Assert.Equal(GuardAction.Allow, breakGlassSignIn.Action);
        Assert.Equal(4, await harness.Db.GuardEvents.CountAsync(Ct));
    }

    [Fact]
    public async Task SignIn_BelowLockdown_IsAllowedAndNotRecorded()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 2);

        var decision = await harness.Service.EvaluateAsync(SignIn("alice"), Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Empty(await harness.Db.GuardEvents.ToListAsync(Ct));
    }

    [Fact]
    public async Task Lockdown_WithoutBreakGlassAccount_IsRefused()
    {
        using var harness = new GuardHarness();

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Lockdown }, "alice"));

        Assert.Contains("break-glass", refused.Message);
        Assert.Equal(GuardLevel.Guarded, (await harness.Service.GetStatusAsync()).Level);
    }

    [Fact]
    public async Task Lockdown_StartsAtOnce_AndEndsOnItsOwn()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.BreakGlassUsers, "ops-admin");

        var status = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Lockdown, Hours = 2 }, "alice");
        Assert.Equal(GuardLevel.Lockdown, status.Level);
        Assert.NotNull(status.LockdownUntil);

        harness.Clock.Advance(TimeSpan.FromHours(3));
        // the time is up: the guard treats it as Strict even before the job runs
        Assert.Equal(GuardLevel.Strict, (await harness.Service.GetStatusAsync()).Level);

        await harness.Service.ExpireAsync();
        Assert.Equal(2, harness.Settings.Get(GuardSettings.Level));
        Assert.Null(harness.Settings.Get(GuardSettings.LockdownUntil));
    }

    [Fact]
    public async Task BreakGlass_LeavesLockdownAlone()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.BreakGlassUsers, "ops-admin");
        await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Lockdown }, "alice");

        var status = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Guarded }, "ops-admin");

        Assert.Equal(GuardLevel.Guarded, status.Level);
        Assert.Null(status.PendingLevelRequest);
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
    }

    // ---------- custom rules ----------

    [Fact]
    public async Task Custom_StricterRule_AppliesAtOnce_AndDecidesTheAction()
    {
        using var harness = new GuardHarness();

        // at Guarded "someone sets another user's password" is only recorded; custom makes it wait for approval
        var status = await harness.Service.SetCustomAsync(new GuardCustomRequest
        {
            Enabled = true,
            Actions = [new GuardRuleAction { RuleId = "VC-GUARD-005", Action = GuardAction.RequireApproval }],
        }, "alice");

        Assert.True(status.CustomMode);
        Assert.Null(status.PendingCustomRequest);
        Assert.Equal(GuardLevel.Guarded, status.Level);
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Example("password-of-other"), Ct)).Action);
        // the other rules keep their Guarded action
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);
    }

    [Fact]
    public async Task Custom_WeakerRule_WaitsForAnotherPerson_ThenApplies()
    {
        using var harness = new GuardHarness();

        var waiting = await harness.Service.SetCustomAsync(new GuardCustomRequest
        {
            Enabled = true,
            Actions = [new GuardRuleAction { RuleId = "VC-GUARD-002", Action = GuardAction.Notify }],
            Comment = "bulk import",
        }, "alice");

        Assert.False(waiting.CustomMode);
        Assert.NotNull(waiting.PendingCustomRequest);
        Assert.Equal("RequireApproval", waiting.PendingCustomRequest.Old["VC-GUARD-002"]?.ToString());
        Assert.Equal("Notify", waiting.PendingCustomRequest.New["VC-GUARD-002"]?.ToString());
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);

        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(waiting.PendingCustomRequest.Id, "alice", null));
        await harness.Service.ApproveAsync(waiting.PendingCustomRequest.Id, "bob", null);

        var status = await harness.Service.GetStatusAsync();
        Assert.True(status.CustomMode);
        Assert.Equal(GuardAction.Notify, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);
    }

    [Fact]
    public async Task Custom_FromStrict_WaitsForAnotherPerson_EvenWithStricterRules()
    {
        // custom works as Guarded for the rest: leaving Strict drops the rate limits
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 2);

        var waiting = await harness.Service.SetCustomAsync(new GuardCustomRequest
        {
            Enabled = true,
            Actions = [new GuardRuleAction { RuleId = "VC-GUARD-002", Action = GuardAction.Block }],
        }, "alice");

        Assert.NotNull(waiting.PendingCustomRequest);
        Assert.Equal(GuardLevel.Strict, waiting.Level);
    }

    [Fact]
    public async Task Custom_ToALevelThatWeakensARule_WaitsForAnotherPerson()
    {
        using var harness = new GuardHarness();
        await harness.Service.SetCustomAsync(new GuardCustomRequest
        {
            Enabled = true,
            Actions = [new GuardRuleAction { RuleId = "VC-GUARD-002", Action = GuardAction.Block }],
        }, "alice");

        // Strict asks for approval where custom blocks: weaker for that rule
        var waiting = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Strict }, "alice");
        Assert.True(waiting.CustomMode);
        Assert.NotNull(waiting.PendingLevelRequest);

        // Lockdown is stricter than anything: at once, and custom mode ends
        harness.Settings.Set(GuardSettings.BreakGlassUsers, "ops-admin");
        var lockdown = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Lockdown }, "alice");
        Assert.Equal(GuardLevel.Lockdown, lockdown.Level);
        Assert.False(lockdown.CustomMode);
    }

    [Fact]
    public async Task Custom_ActionsGoOnlyThroughTheGuardApi()
    {
        Assert.True(GuardPrivileges.IsGuardStateSetting("SecurityPosture.Guard.CustomMode"));
        Assert.True(GuardPrivileges.IsGuardStateSetting("SecurityPosture.Guard.CustomActions"));
        Assert.Equal("VC-GUARD-002=Block;VC-GUARD-005=Notify",
            GuardSettingsStore.FormatActions(GuardSettingsStore.ParseActions("vc-guard-005 = notify; VC-GUARD-002=Block;bad;X=Nope")
                .ToDictionary(x => x.Key.ToUpperInvariant(), x => x.Value)));
        await Task.CompletedTask;
    }

    // ---------- four eyes ----------

    [Fact]
    public async Task LoweringTheLevel_NeedsAnotherPersonsApproval()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 2);

        var waiting = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Observe, Comment = "migration" }, "alice");
        Assert.Equal(GuardLevel.Strict, waiting.Level);
        Assert.NotNull(waiting.PendingLevelRequest);
        Assert.Equal(GuardLevel.Observe, waiting.PendingLevelRequest.Level);

        var own = await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(waiting.PendingLevelRequest.Id, "Alice", null));
        Assert.Contains("another person must decide", own.Message);

        var approved = await harness.Service.ApproveAsync(waiting.PendingLevelRequest.Id, "bob", "ok");
        Assert.Equal(GuardRequestState.Approved, approved.State);
        Assert.Equal(GuardLevel.Observe, (await harness.Service.GetStatusAsync()).Level);
    }

    [Fact]
    public async Task RaisingTheLevel_TakesEffectAtOnce_AndDropsAPendingLowerRequest()
    {
        using var harness = new GuardHarness();
        var lower = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Observe }, "alice");

        var raised = await harness.Service.SetLevelAsync(new GuardLevelRequest { Level = GuardLevel.Strict }, "carol");

        Assert.Equal(GuardLevel.Strict, raised.Level);
        Assert.Null(raised.PendingLevelRequest);
        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(lower.PendingLevelRequest.Id)).State);
    }

    [Fact]
    public async Task Permit_LetsTheSameOperationThroughOnce()
    {
        using var harness = new GuardHarness();
        var context = Example("admin-flag");

        var first = await harness.Service.EvaluateAsync(context, Ct);
        Assert.Equal(GuardAction.RequireApproval, first.Action);
        Assert.Equal("GR-0001", first.RequestNumber);
        Assert.Contains("GR-0001", first.Message);

        // asking again before the approval reuses the pending request
        var again = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        Assert.Equal(first.RequestId, again.RequestId);

        var own = await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(first.RequestId, "ALICE", null));
        Assert.Contains("another person must decide", own.Message);

        var approved = await harness.Service.ApproveAsync(first.RequestId, "bob", null);
        Assert.Equal(GuardRequestState.Approved, approved.State);
        Assert.Equal(approved.DecidedDate!.Value.AddMinutes(GuardSettings.DefaultPermitMinutes), approved.ExpiresDate);

        // another person repeating the operation doesn't get alice's permit
        var otherActor = Example("admin-flag");
        otherActor.Actor = "mallory";
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(otherActor, Ct)).Action);

        var permitted = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        Assert.Equal(GuardAction.Allow, permitted.Action);
        Assert.Equal(first.RequestId, permitted.PermitId);
        Assert.Equal(GuardRequestState.Used, (await harness.Service.GetRequestAsync(first.RequestId)).State);

        var secondTime = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        Assert.Equal(GuardAction.RequireApproval, secondTime.Action);
        Assert.NotEqual(first.RequestId, secondTime.RequestId);
        Assert.Equal("GR-0003", secondTime.RequestNumber);
    }

    [Fact]
    public async Task Permit_DoesNotCoverAChangedOperation()
    {
        using var harness = new GuardHarness();
        var first = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        await harness.Service.ApproveAsync(first.RequestId, "bob", null);

        var different = Example("admin-flag");
        different.New["email"] = "attacker@example.com";

        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(different, Ct)).Action);
    }

    [Fact]
    public async Task Expire_EndsOldPendingRequestsAndUnusedPermits()
    {
        using var harness = new GuardHarness();
        var pending = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        var permit = await harness.Service.EvaluateAsync(Example("module-install"), Ct);
        await harness.Service.ApproveAsync(permit.RequestId, "bob", null);

        harness.Clock.Advance(TimeSpan.FromDays(GuardService.PendingDays + 1));
        await harness.Service.ExpireAsync();

        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(pending.RequestId)).State);
        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(permit.RequestId)).State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(pending.RequestId, "bob", null));
    }

    [Fact]
    public async Task Searches_ReturnNewestFirst_AndStatusCountsTheLastWeek()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.Level, 0);
        await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        await harness.Service.EvaluateAsync(Example("module-install"), Ct);

        var events = await harness.Service.SearchEventsAsync(new GuardEventSearchCriteria { Take = 1 });
        Assert.Equal(2, events.TotalCount);
        Assert.Equal(GuardOperations.ModuleChanging, events.Results.Single().Operation);

        var byKeyword = await harness.Service.SearchEventsAsync(new GuardEventSearchCriteria { Keyword = "elena" });
        Assert.Equal(1, byKeyword.TotalCount);

        var status = await harness.Service.GetStatusAsync();
        Assert.Equal(2, status.LastWeek[nameof(GuardAction.Notify)]);
        Assert.Equal(0, status.LastWeek[nameof(GuardAction.Block)]);
        Assert.Equal(15, status.Rules.Count);
    }

    // ---------- rules from active packs ----------

    [Fact]
    public async Task RuleProvider_AddsGuardsOfActivePacks_ButNotVirtoRulesFromOtherSources()
    {
        var name = Guid.NewGuid().ToString("N");
        var services = new ServiceCollection();
        services.AddDbContext<SecurityPostureDbContext>(o => o.UseInMemoryDatabase(name));
        await using var provider = services.BuildServiceProvider();
        await using (var db = new SecurityPostureDbContext(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(name).Options))
        {
            db.RuleSources.Add(new RuleSourceEntity { Id = "org", Name = "org", Kind = nameof(RuleSourceKind.LocalFolder), Enabled = true, CreatedDate = DateTime.UtcNow });
            db.RulePackVersions.Add(new RulePackVersionEntity
            {
                Id = "v1", SourceId = "org", PackId = "org-guards", Version = "1.0.0", State = nameof(RulePackState.Active), CreatedDate = DateTime.UtcNow,
                Content = """
                    apiVersion: securityposture.virtocommerce.com/v1
                    kind: RulePack
                    metadata: { id: org-guards, version: 1.0.0, publisher: Org }
                    guards:
                      - { id: ORG-GUARD-001, title: Any role change, on: role.changing, when: 'true', actions: { "0": Notify } }
                      - { id: VC-GUARD-010, title: Hijacked, on: module.changing, when: 'false', actions: { "0": Allow } }
                    """,
            });
            await db.SaveChangesAsync(Ct);
        }

        var rules = await new GuardRuleProvider(provider.GetRequiredService<IServiceScopeFactory>(), new TestPlatformMemoryCache(), NullLogger<GuardRuleProvider>.Instance)
            .GetRulesAsync();

        Assert.Equal(16, rules.Count); // 15 built-in + the organization's own
        Assert.Contains(rules, r => r.Id == "ORG-GUARD-001" && r.PackId == "org-guards");
        Assert.Equal("vc-guard", rules.Single(r => r.Id == "VC-GUARD-010").PackId);
    }

    // ---------- examples ----------

    private static GuardContext SignIn(string userName) => new()
    {
        Operation = GuardOperations.SignIn, Actor = userName, TargetKey = userName,
        New = new Dictionary<string, object> { ["userName"] = userName },
    };

    private static GuardContext GuardSettingChange(bool first) => Op(GuardOperations.SettingSaving, "settings",
        new() { ["names"] = Array.Empty<string>(), ["securityNames"] = Array.Empty<string>(), ["guardNames"] = Array.Empty<string>(), ["firstBreakGlass"] = false },
        new()
        {
            ["names"] = new[] { "SecurityPosture.Guard.BreakGlassUsers" }, ["securityNames"] = Array.Empty<string>(),
            ["guardNames"] = new[] { "SecurityPosture.Guard.BreakGlassUsers" }, ["firstBreakGlass"] = first,
        });

    private static GuardContext Example(string name) => name switch
    {
        "customer-promoted" => UserChange(o => o["userType"] = "Customer", n => n["userType"] = "Manager"),
        "admin-flag" => UserChange(null, n => n["isAdministrator"] = true),
        "privileged-role" => UserChange(null, n =>
        {
            n["roles"] = new[] { "security-admins" };
            n["addedRoles"] = new[] { "security-admins" };
            n["addedPrivilegedRoles"] = new[] { "security-admins" };
        }),
        "two-factor-off" => UserChange(o => o["twoFactorEnabled"] = true, n => n["twoFactorEnabled"] = false),
        "backoffice-user-deleted" => UserChange(null, n => n["state"] = "Deleted"),
        "harmless-user-edit" => UserChange(null, n => n["email"] = "elena.n@example.com"),
        "customer-registration" => UserRegistration(),
        "privileged-permission" => Op(GuardOperations.RoleChanging, "security-admins",
            new() { ["name"] = "security-admins", ["permissions"] = Array.Empty<string>(), ["state"] = "Modified" },
            new() { ["name"] = "security-admins", ["permissions"] = new[] { "platform:security:update" }, ["state"] = "Modified", ["addedPrivilegedPermissions"] = new[] { "platform:security:update" } }),
        "role-without-privileged-permission" => Op(GuardOperations.RoleChanging, "catalog-editors",
            new() { ["name"] = "catalog-editors", ["permissions"] = Array.Empty<string>(), ["state"] = "Modified" },
            new() { ["name"] = "catalog-editors", ["permissions"] = new[] { "catalog:update" }, ["state"] = "Modified", ["addedPrivilegedPermissions"] = Array.Empty<string>() }),
        "password-of-other" => Op(GuardOperations.UserPassword, "elena.novak", PasswordState(), PasswordState()),
        "own-password" => Actor(Op(GuardOperations.UserPassword, "alice", PasswordState(), PasswordState()), "alice"),
        "admin-api-key" => Op(GuardOperations.ApiKeySaving, "key-1",
            new() { ["userName"] = "", ["isActive"] = false, ["ownerPrivileged"] = false },
            new() { ["userName"] = "integration-admin", ["isActive"] = true, ["ownerPrivileged"] = true }),
        "inactive-api-key" => Op(GuardOperations.ApiKeySaving, "key-2",
            new() { ["userName"] = "integration-admin", ["isActive"] = true, ["ownerPrivileged"] = true },
            new() { ["userName"] = "integration-admin", ["isActive"] = false, ["ownerPrivileged"] = true }),
        "client-credentials" => Op(GuardOperations.OAuthAppSaving, "erp",
            new() { ["clientId"] = "erp", ["grantTypes"] = new[] { "authorization_code" }, ["redirectUris"] = new[] { "https://erp" }, ["requirePkce"] = true },
            new() { ["clientId"] = "erp", ["grantTypes"] = new[] { "authorization_code", "client_credentials" }, ["redirectUris"] = new[] { "https://erp" }, ["requirePkce"] = true, ["addedRedirectUris"] = Array.Empty<string>() }),
        "redirect-uri" => Op(GuardOperations.OAuthAppSaving, "erp",
            new() { ["clientId"] = "erp", ["grantTypes"] = new[] { "authorization_code" }, ["redirectUris"] = new[] { "https://erp" }, ["requirePkce"] = true },
            new() { ["clientId"] = "erp", ["grantTypes"] = new[] { "authorization_code" }, ["redirectUris"] = new[] { "https://erp", "https://evil" }, ["requirePkce"] = true, ["addedRedirectUris"] = new[] { "https://evil" } }),
        "module-install" => Op(GuardOperations.ModuleChanging, "VirtoCommerce.Something",
            new() { ["modules"] = Array.Empty<string>(), ["action"] = "" },
            new() { ["modules"] = new[] { "VirtoCommerce.Something" }, ["action"] = "install" }),
        "security-setting" => Op(GuardOperations.SettingSaving, "settings",
            new() { ["names"] = Array.Empty<string>(), ["securityNames"] = Array.Empty<string>() },
            new() { ["names"] = new[] { "VirtoCommerce.Platform.Security.AccountLockout.MaxFailedAccessAttempts" }, ["securityNames"] = new[] { "VirtoCommerce.Platform.Security.AccountLockout.MaxFailedAccessAttempts" } }),
        "ordinary-setting" => Op(GuardOperations.SettingSaving, "settings",
            new() { ["names"] = Array.Empty<string>(), ["securityNames"] = Array.Empty<string>() },
            new() { ["names"] = new[] { "Catalog.Search.UseFullObjectIndexStoring" }, ["securityNames"] = Array.Empty<string>() }),
        "impersonation" => Op(GuardOperations.Impersonation, "elena.novak", PasswordState(), PasswordState()),
        "guard-setting" => GuardSettingChange(first: false),
        "first-break-glass" => GuardSettingChange(first: true),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    private static GuardContext Actor(GuardContext context, string actor)
    {
        context.Actor = actor;
        return context;
    }

    private static Dictionary<string, object> PasswordState() => new()
    {
        ["userName"] = "elena.novak", ["userType"] = "Manager", ["isAdministrator"] = false, ["privileged"] = false,
    };

    private static GuardContext Op(string operation, string target, Dictionary<string, object> old, Dictionary<string, object> @new) => new()
    {
        Operation = operation, Actor = "alice", TargetKey = target, TargetName = target, Old = old, New = @new,
        Summary = $"{operation} {target}", IpAddress = "10.0.0.1",
    };

    private static Dictionary<string, object> UserState() => new()
    {
        ["userName"] = "elena.novak", ["userType"] = "Manager", ["isAdministrator"] = false, ["roles"] = Array.Empty<string>(),
        ["privileged"] = false, ["lockoutEnabled"] = true, ["twoFactorEnabled"] = false, ["email"] = "elena@example.com", ["state"] = "Modified",
    };

    private static GuardContext UserChange(Action<Dictionary<string, object>> changeOld, Action<Dictionary<string, object>> changeNew)
    {
        var old = UserState();
        changeOld?.Invoke(old);
        var @new = UserState();
        @new["userType"] = old["userType"];
        @new["twoFactorEnabled"] = old["twoFactorEnabled"];
        @new["addedRoles"] = Array.Empty<string>();
        @new["addedPrivilegedRoles"] = Array.Empty<string>();
        changeNew?.Invoke(@new);
        return new GuardContext
        {
            Operation = GuardOperations.UserChanging, Actor = "alice", TargetKey = "elena.novak", TargetName = "elena.novak",
            Summary = "Change elena.novak", Old = old, New = @new,
        };
    }

    private static GuardContext UserRegistration()
    {
        var empty = new Dictionary<string, object>
        {
            ["userName"] = "", ["userType"] = "", ["isAdministrator"] = false, ["roles"] = Array.Empty<string>(), ["privileged"] = false,
            ["lockoutEnabled"] = false, ["twoFactorEnabled"] = false, ["email"] = "", ["state"] = "",
        };
        var @new = new Dictionary<string, object>
        {
            ["userName"] = "shopper@example.com", ["userType"] = "Customer", ["isAdministrator"] = false, ["roles"] = Array.Empty<string>(),
            ["privileged"] = false, ["lockoutEnabled"] = true, ["twoFactorEnabled"] = false, ["email"] = "shopper@example.com", ["state"] = "Added",
            ["addedRoles"] = Array.Empty<string>(), ["addedPrivilegedRoles"] = Array.Empty<string>(),
        };
        return new GuardContext
        {
            Operation = GuardOperations.UserChanging, Actor = null, TargetKey = "shopper@example.com", Old = empty, New = @new,
        };
    }

    [Fact]
    public async Task NewInstallation_StartsAtObserve_AndOnlyRecords()
    {
        using var harness = new GuardHarness();
        harness.Settings.Clear(GuardSettings.Level);

        var status = await harness.Service.GetStatusAsync();
        var decision = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);

        Assert.Equal(GuardLevel.Observe, status.Level);
        Assert.Equal(GuardAction.Notify, decision.Action);
    }

    // ---------- harness ----------

    private sealed class GuardHarness : IDisposable
    {
        public GuardHarness()
        {
            Db = new SecurityPostureDbContext(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
            Service = new GuardService(Db, new GuardSettingsStore(Settings), new BuiltinGuardRules(), new GuardRuleEvaluator(NullLogger<GuardRuleEvaluator>.Instance),
                new RecordingEvents(Events), Clock, NullLogger<GuardService>.Instance);
            // the tests run at Guarded unless they set a level; a new installation starts at Observe (its own test)
            Settings.Set(GuardSettings.Level, (int)GuardLevel.Guarded);
        }

        public SecurityPostureDbContext Db { get; }
        public GuardSettingsFake Settings { get; } = new();
        public TestClock Clock { get; } = new();
        public List<object> Events { get; } = [];
        public GuardService Service { get; }

        public void Dispose() => Db.Dispose();
    }

    private sealed class BuiltinGuardRules : IGuardRuleProvider
    {
        private static readonly IList<GuardRule> _rules = GuardRuleParser.ParseBuiltin();
        public Task<IList<GuardRule>> GetRulesAsync() => Task.FromResult(_rules);
    }

    /// <summary>The guard settings in memory, with the registered defaults.</summary>
    private sealed class GuardSettingsFake : ISettingsManager
    {
        private readonly Dictionary<string, object> _values = new(StringComparer.OrdinalIgnoreCase);

        public void Set(SettingDescriptor descriptor, object value) => _values[descriptor.Name] = value;
        public void Clear(SettingDescriptor descriptor) => _values.Remove(descriptor.Name);
        public object Get(SettingDescriptor descriptor) => _values.TryGetValue(descriptor.Name, out var v) ? v : null;

        public Task<ObjectSettingEntry> GetObjectSettingAsync(string name, string objectType = null, string objectId = null)
        {
            var descriptor = GuardSettings.AllGuardSettings.FirstOrDefault(d => d.Name == name);
            return Task.FromResult(new ObjectSettingEntry
            {
                Name = name, ValueType = descriptor?.ValueType ?? SettingValueType.ShortText,
                Value = _values.TryGetValue(name, out var v) ? v : null, DefaultValue = descriptor?.DefaultValue,
            });
        }

        public async Task<IEnumerable<ObjectSettingEntry>> GetObjectSettingsAsync(IEnumerable<string> names, string objectType = null, string objectId = null)
        {
            var result = new List<ObjectSettingEntry>();
            foreach (var name in names)
            {
                result.Add(await GetObjectSettingAsync(name, objectType, objectId));
            }
            return result;
        }

        public Task SaveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings)
        {
            foreach (var s in objectSettings)
            {
                _values[s.Name] = s.Value;
            }
            return Task.CompletedTask;
        }

        public Task RemoveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public IEnumerable<SettingDescriptor> AllRegisteredSettings => GuardSettings.AllGuardSettings;
        public void RegisterSettings(IEnumerable<SettingDescriptor> settings, string moduleId = null) { }
        public void RegisterSettingsForType(IEnumerable<SettingDescriptor> settings, string typeName) { }
        public IEnumerable<SettingDescriptor> GetSettingsForType(string typeName) => [];
        public IDictionary<string, string[]> GetSettingTypeAssignments() => new Dictionary<string, string[]>();
    }

    private sealed class RecordingEvents(List<object> events) : IEventPublisher
    {
        public Task Publish<TEvent>(TEvent @event, CancellationToken cancellationToken = default) where TEvent : IEvent
        {
            events.Add(@event);
            return Task.CompletedTask;
        }
    }

    private sealed class TestClock : ISecurityPostureClock
    {
        private DateTime _now = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        public DateTime UtcNow => _now = _now.AddSeconds(1);
        public DateTime Peek => _now;
        public void Advance(TimeSpan by) => _now = _now.Add(by);
    }

    private sealed class TestPlatformMemoryCache : IPlatformMemoryCache
    {
        private readonly MemoryCache _cache = new(new MemoryCacheOptions());
        public MemoryCacheEntryOptions GetDefaultCacheEntryOptions() => new();
        public ICacheEntry CreateEntry(object key) => _cache.CreateEntry(key);
        public void Remove(object key) => _cache.Remove(key);
        public bool TryGetValue(object key, out object value) => _cache.TryGetValue(key, out value);
        public void Dispose() => _cache.Dispose();
    }

    private static class RuleSourceServiceReader
    {
        public static string Embedded(string name) => Data.Services.RuleSourceService.ReadEmbedded(name);
    }
}

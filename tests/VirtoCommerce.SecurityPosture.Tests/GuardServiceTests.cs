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
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using Xunit;
using GuardSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Guard;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Security Guard against a database: the built-in rules, the three modes, operators and their access, trusted clients,
/// the four-eyes flow for access, operators and leaving Protect, and the emergency stop.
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
    };

    [Theory]
    [MemberData(nameof(BuiltinExamples))]
    public async Task BuiltinRule_MatchesItsExample_AndObserveOnlyRecordsIt(string ruleId, string example)
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Observe);

        var decision = await harness.Service.EvaluateAsync(Example(example), Ct);

        Assert.Equal(ruleId, decision.RuleId);
        Assert.Equal(GuardAction.Notify, decision.Action);
        Assert.NotNull(decision.EventId);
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

        var decision = await harness.Service.EvaluateAsync(Example(example), Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Null(decision.RuleId);
        Assert.Null(decision.EventId);
        Assert.Empty(await harness.Db.GuardEvents.ToListAsync(Ct));
    }

    [Fact]
    public void BuiltinPack_IsTheCopyPublishedInRules_AndSaysWhatEachRuleDoesInProtect()
    {
        var embedded = RuleSourceServiceReader.Embedded(GuardRuleParser.BuiltinPackFile);
        var published = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "rules", "packs", GuardRuleParser.BuiltinPackFile));
        Assert.Equal(published.ReplaceLineEndings(), embedded.ReplaceLineEndings());

        var rules = GuardRuleParser.ParseBuiltin();
        Assert.Equal(14, rules.Count);
        Assert.All(rules, r => Assert.Equal(GuardRuleParser.BuiltinPackId, r.PackId));
        var recordOnly = rules.Where(r => r.Protect == GuardProtect.Notify).Select(r => r.Id).Order().ToList();
        Assert.Equal(["VC-GUARD-005", "VC-GUARD-009", "VC-GUARD-011", "VC-GUARD-012", "VC-GUARD-013"], recordOnly);
        // the control parser accepts a pack with guards only
        Assert.Empty(Data.Services.RulePackParser.Parse(embedded).Controls);
    }

    [Fact]
    public void Parser_ReadsProtect_DefaultsToAccess_AndRejectsUnknownValues()
    {
        const string header = "apiVersion: securityposture.virtocommerce.com/v1\nkind: RulePack\nmetadata: { id: org, version: 1.0.0, publisher: Org }\nguards:\n";
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.signin, when: 'true' }"));
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', protect: maybe }"));
        Assert.Throws<InvalidOperationException>(() => GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', protect: '1' }"));
        Assert.Equal(GuardProtect.Access, GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true' }").Single().Protect);
        Assert.Equal(GuardProtect.Notify, GuardRuleParser.Parse(header + "  - { id: ORG-1, on: user.changing, when: 'true', protect: notify }").Single().Protect);
    }

    // ---------- modes ----------

    [Fact]
    public async Task Off_ChecksNothing_AndRecordsNothing()
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Off);

        var decision = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Null(decision.EventId);
        Assert.Empty(await harness.Db.GuardEvents.ToListAsync(Ct));
    }

    [Fact]
    public async Task NewInstallation_StartsInObserve_AndOnlyRecords()
    {
        using var harness = new GuardHarness();
        harness.Settings.Clear(GuardSettings.Mode);

        var status = await harness.Service.GetStatusAsync();
        var decision = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);

        Assert.Equal(GuardMode.Observe, status.Mode);
        Assert.Equal(GuardAction.Notify, decision.Action);
    }

    [Fact]
    public async Task Protect_RuleThatOnlyRecords_IsRecorded_EvenForSomeoneWhoIsNotAnOperator()
    {
        using var harness = new GuardHarness();

        var decision = await harness.Service.EvaluateAsync(Actor(Example("password-of-other"), "mallory"), Ct);

        Assert.Equal(GuardAction.Notify, decision.Action);
        Assert.Equal("VC-GUARD-005", decision.RuleId);
        Assert.Equal(GuardMode.Protect, decision.Mode);
    }

    [Fact]
    public async Task Protect_SomeoneWhoIsNotAnOperator_IsBlocked_AndGetsNoRequest()
    {
        using var harness = new GuardHarness();

        var decision = await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "mallory"), Ct);

        Assert.Equal(GuardAction.Block, decision.Action);
        Assert.Contains("only its operators", decision.Message);
        Assert.Null(decision.RequestId);
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
        Assert.Contains(harness.Events, e => e is GuardDecisionEvent);
    }

    [Fact]
    public async Task Protect_OperatorWithoutAccess_GetsAnAccessRequest_ThatARepeatReuses()
    {
        using var harness = new GuardHarness();

        var first = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        var again = await harness.Service.EvaluateAsync(Example("privileged-role"), Ct);
        var other = await harness.Service.EvaluateAsync(Example("module-install"), Ct);

        // one request per person, whatever the change: the approver decides once
        Assert.Equal(GuardAction.RequireApproval, first.Action);
        Assert.Equal(first.RequestId, again.RequestId);
        Assert.Equal(first.RequestId, other.RequestId);
        var request = await harness.Service.GetRequestAsync(first.RequestId);
        Assert.Equal(GuardRequestKinds.Access, request.Kind);
        Assert.Equal(GuardRequestState.Pending, request.State);
        var access = GuardService.ToAccess(request);
        Assert.Equal(["alice"], access.Users);
        Assert.Equal(GuardService.DefaultAccessHours, access.Hours);
    }

    [Fact]
    public async Task AfterTheFact_IsOnlyRecorded_NeverCreatesARequest()
    {
        using var harness = new GuardHarness();
        var context = Actor(Example("admin-flag"), "mallory");
        context.AfterTheFact = true;

        var decision = await harness.Service.EvaluateAsync(context, Ct);

        Assert.Equal(GuardAction.Notify, decision.Action);
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
    }

    [Fact]
    public async Task TrustedClient_IsAllowed_AndRecordedWithTheReason()
    {
        using var harness = new GuardHarness();
        harness.Settings.Set(GuardSettings.TrustedClients, "erp-sync");
        var context = Actor(Example("admin-flag"), "integration");
        context.Client = "erp-sync";

        var decision = await harness.Service.EvaluateAsync(context, Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Equal(GuardService.ReasonTrustedClient, (await harness.Db.GuardEvents.SingleAsync(Ct)).Reason);
    }

    [Fact]
    public async Task SignIn_IsAllowed_AndNotRecorded()
    {
        using var harness = new GuardHarness();

        var decision = await harness.Service.EvaluateAsync(new GuardContext { Operation = GuardOperations.SignIn, Actor = "mallory" }, Ct);

        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.Empty(await harness.Db.GuardEvents.ToListAsync(Ct));
    }

    // ---------- access ----------

    [Fact]
    public async Task Access_GivenByAnotherPerson_WorksAtOnce_ForEveryRiskyChange_OfItsOperatorsOnly()
    {
        using var harness = new GuardHarness();

        var given = await harness.Service.GiveAccessAsync(Access(["alice"], 4), "olga", canGive: true);

        Assert.Equal(GuardRequestState.Approved, given.State);
        Assert.Equal("olga", given.DecidedBy);
        var allowed = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        Assert.Equal(GuardAction.Allow, allowed.Action);
        Assert.Equal(given.Id, allowed.PermitId);
        Assert.Equal($"{GuardService.ReasonAccess} {given.Number}", (await harness.Db.GuardEvents.SingleAsync(e => e.Id == allowed.EventId, Ct)).Reason);
        // the access covers every risky change, but it is alice's, not olga's
        foreach (var example in new[] { "module-install", "client-credentials", "guard-setting" })
        {
            Assert.Equal(GuardAction.Allow, (await harness.Service.EvaluateAsync(Example(example), Ct)).Action);
        }
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "olga"), Ct)).Action);

        var status = await harness.Service.GetStatusAsync();
        var active = Assert.Single(status.ActiveAccess);
        Assert.Equal(["alice"], active.Users);
        Assert.Equal("olga", active.GivenBy);
    }

    [Fact]
    public async Task Access_ForYourself_WaitsForAnotherPerson_WhoIsNotInIt()
    {
        using var harness = new GuardHarness();

        var asked = await harness.Service.GiveAccessAsync(Access(["alice", "olga"], 2), "alice", canGive: true);

        Assert.Equal(GuardRequestState.Pending, asked.State);
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Example("module-install"), Ct)).Action);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(asked.Id, "alice", null));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(asked.Id, "olga", null));

        var approved = await harness.Service.ApproveAsync(asked.Id, "bob", "go");

        Assert.Equal(GuardRequestState.Approved, approved.State);
        Assert.True(approved.ExpiresDate > harness.Clock.Peek.AddHours(1.9));
        Assert.Equal(GuardAction.Allow, (await harness.Service.EvaluateAsync(Example("module-install"), Ct)).Action);
    }

    [Fact]
    public async Task Access_ThatEnded_OrWasRevoked_StopsWorking()
    {
        using var harness = new GuardHarness();
        var ending = await harness.Service.GiveAccessAsync(Access(["alice"], 1), "olga", canGive: true);
        var revoked = await harness.Service.GiveAccessAsync(Access(["olga"], 8), "bob", canGive: true);

        await harness.Service.RevokeAccessAsync(revoked.Id, "bob", "done");
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "olga"), Ct)).Action);
        Assert.Equal(GuardAction.Allow, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);

        harness.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(GuardAction.RequireApproval, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);
        await harness.Service.ExpireAsync();
        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(ending.Id)).State);
        Assert.Equal(GuardRequestState.Revoked, (await harness.Service.GetRequestAsync(revoked.Id)).State);
        Assert.Empty((await harness.Service.GetStatusAsync()).ActiveAccess);
    }

    [Fact]
    public async Task EmergencyAccess_IsForYourselfAlone_AnHour_WithoutASecondPerson()
    {
        using var harness = new GuardHarness();

        var emergency = await harness.Service.GiveAccessAsync(Access(["alice"], 24, emergency: true), "alice", canGive: false);

        Assert.Equal(GuardRequestState.Approved, emergency.State);
        Assert.True(emergency.ExpiresDate <= harness.Clock.Peek.AddHours(1));
        var decision = await harness.Service.EvaluateAsync(Example("module-install"), Ct);
        Assert.Equal(GuardAction.Allow, decision.Action);
        Assert.StartsWith(GuardService.ReasonEmergencyAccess, (await harness.Db.GuardEvents.SingleAsync(e => e.Id == decision.EventId, Ct)).Reason);
        Assert.Contains(await harness.Db.GuardEvents.ToListAsync(Ct), e => e.Operation == GuardOperations.AccessChanging && e.Severity == "high");
        // not for other people, not for someone who isn't an operator
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["olga"], 1, emergency: true), "alice", canGive: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["mallory"], 1, emergency: true), "mallory", canGive: false));
    }

    [Fact]
    public async Task Access_IsRefused_WhenItIsNotWellFormed_OrComesFromSomeoneWhoMayNotGiveIt()
    {
        using var harness = new GuardHarness();

        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["mallory"], 1), "olga", canGive: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["alice"], 25), "olga", canGive: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["alice"], 0), "olga", canGive: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access([], 1), "olga", canGive: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(new GuardAccessRequest { Users = ["alice"], Hours = 1 }, "olga", canGive: true));
        // an operator who isn't a security officer asks for themself, never for someone else
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.GiveAccessAsync(Access(["alice"], 1), "olga", canGive: false));
        Assert.Empty(await harness.Db.GuardRequests.ToListAsync(Ct));
    }

    [Fact]
    public async Task EmergencyStop_RevokesEveryAccess_AndRejectsEveryAccessRequest()
    {
        using var harness = new GuardHarness();
        var given = await harness.Service.GiveAccessAsync(Access(["alice"], 8), "olga", canGive: true);
        var asked = await harness.Service.GiveAccessAsync(Access(["olga"], 1), "olga", canGive: true);

        var result = await harness.Service.EmergencyStopAsync("bob", "incident");

        Assert.Equal(1, result.AccessRevoked);
        Assert.Equal(1, result.RequestsRejected);
        Assert.Equal(GuardRequestState.Revoked, (await harness.Service.GetRequestAsync(given.Id)).State);
        Assert.Equal(GuardRequestState.Rejected, (await harness.Service.GetRequestAsync(asked.Id)).State);
        Assert.NotEqual(GuardAction.Allow, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);
    }

    // ---------- mode ----------

    [Fact]
    public async Task RaisingTheMode_AppliesAtOnce_AndDropsAPendingRequestToLeaveProtect()
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Off);

        await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Observe }, "alice");
        Assert.Equal(GuardMode.Observe, (await harness.Service.GetStatusAsync()).Mode);
        await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Protect }, "alice");
        Assert.Equal(GuardMode.Protect, (await harness.Service.GetStatusAsync()).Mode);

        var status = await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Observe }, "alice");
        Assert.NotNull(status.PendingModeRequest);
        Assert.Contains(await harness.Db.GuardEvents.ToListAsync(Ct), e => e.Operation == GuardOperations.ModeChanging);
    }

    [Fact]
    public async Task LeavingProtect_NeedsAnotherPersonsApproval()
    {
        using var harness = new GuardHarness();

        var status = await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Off, Comment = "migration" }, "alice");

        Assert.Equal(GuardMode.Protect, status.Mode);
        var request = status.PendingModeRequest;
        Assert.Equal(GuardMode.Off, request.Mode);
        // asking again is the same request; someone else asking is refused until it is decided
        Assert.Equal(request.Id, (await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Off }, "alice")).PendingModeRequest.Id);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Observe }, "olga"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(request.Id, "alice", null));

        await harness.Service.ApproveAsync(request.Id, "bob", null);

        Assert.Equal(GuardMode.Off, (await harness.Service.GetStatusAsync()).Mode);
        Assert.Contains(await harness.Db.GuardEvents.ToListAsync(Ct), e => e.Operation == GuardOperations.ModeChanging && e.Severity == "high");
    }

    [Fact]
    public async Task ObserveToOff_AppliesAtOnce()
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Observe);

        var status = await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Off }, "alice");

        Assert.Equal(GuardMode.Off, status.Mode);
        Assert.Null(status.PendingModeRequest);
        Assert.Equal("Off", harness.Settings.Get(GuardSettings.Mode));
    }

    // ---------- operators ----------

    [Fact]
    public async Task Operators_OutsideProtect_AreAddedAtOnce_AndCloseRequestsTheyCover()
    {
        using var harness = new GuardHarness();
        var waiting = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Add = ["eve"] }, "alice");
        Assert.NotNull(waiting.PendingOperatorRequest);
        harness.Mode(GuardMode.Observe);

        var status = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Add = ["eve", "mallory"] }, "alice");

        Assert.Equal(["alice", "olga", "bob", "eve", "mallory"], status.Operators);
        Assert.Null(status.PendingOperatorRequest);
        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(waiting.PendingOperatorRequest.Id)).State);
    }

    [Fact]
    public async Task Operators_InProtect_AlwaysWaitForAnotherPerson_EvenAfterRemovingEveryone()
    {
        using var harness = new GuardHarness();

        // removing everyone applies at once, but it must not turn the next additions into "first operators"
        var emptied = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Remove = ["alice", "olga", "bob"] }, "alice");
        Assert.Empty(emptied.Operators);
        var status = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Add = ["alice", "mallory"] }, "alice");

        Assert.Empty(status.Operators);
        var request = status.PendingOperatorRequest;
        Assert.NotNull(request);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Add = ["eve"] }, "olga"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(request.Id, "mallory", null));

        await harness.Service.ApproveAsync(request.Id, "olga", null);

        Assert.Equal(["alice", "mallory"], (await harness.Service.GetStatusAsync()).Operators);
    }

    [Fact]
    public async Task Requests_CanBeWithdrawnByTheirRequesterOnly()
    {
        using var harness = new GuardHarness();
        var mode = (await harness.Service.SetModeAsync(new GuardModeRequest { Mode = GuardMode.Observe }, "alice")).PendingModeRequest;

        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.WithdrawAsync(mode.Id, "olga", null));
        var withdrawn = await harness.Service.WithdrawAsync(mode.Id, "alice", null);

        Assert.Equal(GuardRequestState.Revoked, withdrawn.State);
        Assert.Null((await harness.Service.GetStatusAsync()).PendingModeRequest);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(mode.Id, "bob", null));
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.WithdrawAsync(mode.Id, "alice", null));
    }

    [Fact]
    public async Task AskingForAccess_ReplacesYourEarlierRequest()
    {
        using var harness = new GuardHarness();
        var stopped = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        var others = await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "olga"), Ct);

        var asked = await harness.Service.GiveAccessAsync(Access(["alice"], 4), "alice", canGive: false);

        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(stopped.RequestId)).State);
        Assert.Contains(asked.Number, (await harness.Service.GetRequestAsync(stopped.RequestId)).Comment);
        Assert.Equal(GuardRequestState.Pending, (await harness.Service.GetRequestAsync(others.RequestId)).State);
        // the next stopped change reuses the new request
        Assert.Equal(asked.Id, (await harness.Service.EvaluateAsync(Example("module-install"), Ct)).RequestId);
    }

    [Fact]
    public async Task Status_OutsideProtect_ShowsWhoProtectWouldHaveStopped()
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Observe);
        harness.Settings.Set(GuardSettings.TrustedClients, "erp-sync");
        await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "mallory"), Ct);
        await harness.Service.EvaluateAsync(Actor(Example("module-install"), "mallory"), Ct);
        await harness.Service.EvaluateAsync(Actor(Example("privileged-role"), "eve"), Ct);
        await harness.Service.EvaluateAsync(Actor(Example("password-of-other"), "eve"), Ct); // only recorded in Protect
        await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);                       // alice is an operator
        var integration = Actor(Example("admin-flag"), "integration");
        integration.Client = "erp-sync";
        await harness.Service.EvaluateAsync(integration, Ct);                                 // a trusted client

        var status = await harness.Service.GetStatusAsync();

        Assert.Equal(3, status.WouldStopLastWeek);
        Assert.Equal(["mallory", "eve"], status.WouldStopBy.Select(x => x.Actor));
        Assert.Equal([2, 1], status.WouldStopBy.Select(x => x.Count));
        harness.Mode(GuardMode.Protect);
        Assert.Equal(0, (await harness.Service.GetStatusAsync()).WouldStopLastWeek);
    }

    [Fact]
    public async Task OperatorsAddedByOneRequest_CannotApproveIt()
    {
        using var harness = new GuardHarness();

        var status = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Add = ["eve"] }, "alice");

        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(status.PendingOperatorRequest.Id, "eve", null));
    }

    [Fact]
    public async Task RemovingAnOperator_AppliesAtOnce_AndTakesThemOutOfTheirAccess()
    {
        using var harness = new GuardHarness();
        var shared = await harness.Service.GiveAccessAsync(Access(["alice", "olga"], 4), "bob", canGive: true);
        var own = await harness.Service.GiveAccessAsync(Access(["alice"], 4), "bob", canGive: true);

        var status = await harness.Service.SetOperatorsAsync(new GuardOperatorsRequest { Remove = ["alice"] }, "bob");

        Assert.Equal(["olga", "bob"], status.Operators);
        Assert.Equal(["olga"], GuardService.ToAccess(await harness.Service.GetRequestAsync(shared.Id)).Users);
        Assert.Equal(GuardRequestState.Revoked, (await harness.Service.GetRequestAsync(own.Id)).State);
        Assert.Equal(GuardAction.Block, (await harness.Service.EvaluateAsync(Example("admin-flag"), Ct)).Action);
        Assert.Equal(GuardAction.Allow, (await harness.Service.EvaluateAsync(Actor(Example("admin-flag"), "olga"), Ct)).Action);
    }

    // ---------- maintenance and searches ----------

    [Fact]
    public async Task Expire_EndsOldPendingRequests()
    {
        using var harness = new GuardHarness();
        var pending = await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);

        harness.Clock.Advance(TimeSpan.FromDays(GuardService.PendingDays + 1));
        await harness.Service.ExpireAsync();

        Assert.Equal(GuardRequestState.Expired, (await harness.Service.GetRequestAsync(pending.RequestId)).State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Service.ApproveAsync(pending.RequestId, "bob", null));
    }

    [Fact]
    public async Task Searches_ReturnNewestFirst_AndStatusCountsTheLastWeek()
    {
        using var harness = new GuardHarness();
        harness.Mode(GuardMode.Observe);
        await harness.Service.EvaluateAsync(Example("admin-flag"), Ct);
        await harness.Service.EvaluateAsync(Example("module-install"), Ct);

        var events = await harness.Service.SearchEventsAsync(new GuardEventSearchCriteria { Take = 1 });
        Assert.Equal(2, events.TotalCount);
        Assert.Equal(GuardOperations.ModuleChanging, events.Results.Single().Operation);
        Assert.Equal(GuardMode.Observe, events.Results.Single().Mode);

        var byKeyword = await harness.Service.SearchEventsAsync(new GuardEventSearchCriteria { Keyword = "elena" });
        Assert.Equal(1, byKeyword.TotalCount);

        var status = await harness.Service.GetStatusAsync();
        Assert.Equal(2, status.LastWeek[nameof(GuardAction.Notify)]);
        Assert.Equal(0, status.LastWeek[nameof(GuardAction.Block)]);
        Assert.Equal(14, status.Rules.Count);
        Assert.Equal(["alice", "olga", "bob"], status.Operators);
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
                      - { id: ORG-GUARD-001, title: Any role change, on: role.changing, when: 'true', protect: notify }
                      - { id: VC-GUARD-010, title: Hijacked, on: module.changing, when: 'false', protect: notify }
                    """,
            });
            await db.SaveChangesAsync(Ct);
        }

        var rules = await new GuardRuleProvider(provider.GetRequiredService<IServiceScopeFactory>(), new TestPlatformMemoryCache(), NullLogger<GuardRuleProvider>.Instance)
            .GetRulesAsync();

        Assert.Equal(15, rules.Count); // 14 built-in + the organization's own
        Assert.Contains(rules, r => r.Id == "ORG-GUARD-001" && r.PackId == "org-guards" && r.Protect == GuardProtect.Notify);
        Assert.Equal("vc-guard", rules.Single(r => r.Id == "VC-GUARD-010").PackId);
    }

    // ---------- examples ----------

    private static GuardAccessRequest Access(IList<string> users, int hours, bool emergency = false) => new()
    {
        Users = users, Hours = hours, Reason = "release", Emergency = emergency,
    };

    private static GuardContext GuardSettingChange() => Op(GuardOperations.SettingSaving, "settings",
        new() { ["names"] = Array.Empty<string>(), ["securityNames"] = Array.Empty<string>(), ["guardNames"] = Array.Empty<string>() },
        new()
        {
            ["names"] = new[] { "SecurityPosture.Guard.TrustedClients" }, ["securityNames"] = Array.Empty<string>(),
            ["guardNames"] = new[] { "SecurityPosture.Guard.TrustedClients" },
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
        "guard-setting" => GuardSettingChange(),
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

    // ---------- harness ----------

    private sealed class GuardHarness : IDisposable
    {
        public GuardHarness()
        {
            Db = new SecurityPostureDbContext(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
            Service = new GuardService(Db, new GuardSettingsStore(Settings), new BuiltinGuardRules(), new GuardRuleEvaluator(NullLogger<GuardRuleEvaluator>.Instance),
                new RecordingEvents(Events), Clock, NullLogger<GuardService>.Instance);
            // the tests run in Protect with three operators unless they say otherwise; a new installation starts in Observe (its own test)
            Mode(GuardMode.Protect);
            Settings.Set(GuardSettings.Operators, "alice,olga,bob");
        }

        public void Mode(GuardMode mode) => Settings.Set(GuardSettings.Mode, mode.ToString());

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

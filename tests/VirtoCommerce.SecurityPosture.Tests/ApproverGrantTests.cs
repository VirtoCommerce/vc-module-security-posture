using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>Temporary approvers (a preview feature) and the rule-pack fields the home reads: impact and worse-together combinations.</summary>
public class ApproverGrantTests
{
    private static readonly DateTime Now = new(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

    private static ApproverGrant Grant(string grantedBy = "officer") =>
        new() { Id = "g1", UserId = "u2", UserName = "deputy", GrantedBy = grantedBy, ValidUntil = Now.AddDays(7) };

    // ---------- What a grant covers ----------

    [Fact]
    public void Grant_CoversAFix_ButNotOneTheGrantorAskedFor()
    {
        Assert.True(ApproverGrantScope.CoversChange(Grant(), new ChangeRequest { RequestedBy = "someone" }));
        Assert.False(ApproverGrantScope.CoversChange(Grant(), new ChangeRequest { RequestedBy = "OFFICER" }));
        Assert.False(ApproverGrantScope.CoversChange(null, new ChangeRequest { RequestedBy = "someone" }));
        Assert.False(ApproverGrantScope.CoversChange(Grant(), null));
    }

    [Fact]
    public void Grant_CoversRiskAcceptances_OfAtMost30Days()
    {
        Assert.True(ApproverGrantScope.CoversRisk(Grant(), new RiskAcceptance { RequestedBy = "someone", ExpiresDate = Now.AddDays(30) }, Now));
        Assert.False(ApproverGrantScope.CoversRisk(Grant(), new RiskAcceptance { RequestedBy = "someone", ExpiresDate = Now.AddDays(31) }, Now));
        Assert.False(ApproverGrantScope.CoversRisk(Grant(), new RiskAcceptance { RequestedBy = "officer", ExpiresDate = Now.AddDays(5) }, Now));
    }

    [Theory]
    [InlineData(GuardRequestKinds.Operation, GuardOperations.SettingSaving, "medium", true)]
    [InlineData(GuardRequestKinds.Operation, GuardOperations.OAuthAppSaving, "low", true)]
    [InlineData(GuardRequestKinds.Operation, GuardOperations.RoleChanging, "high", false)]
    [InlineData(GuardRequestKinds.Operation, GuardOperations.ApiKeySaving, "critical", false)]
    // these hand over another account, whatever the rule's severity
    [InlineData(GuardRequestKinds.Operation, GuardOperations.UserPassword, "medium", false)]
    [InlineData(GuardRequestKinds.Operation, GuardOperations.Impersonation, "medium", false)]
    // the level and the custom rules stay with the approvers
    [InlineData(GuardRequestKinds.LowerLevel, GuardOperations.LevelChanging, "low", false)]
    [InlineData(GuardRequestKinds.CustomRules, GuardOperations.LevelChanging, "low", false)]
    public void Grant_CoversGuardRequests_OfMediumOrLowRules_ThatHandOverNoAccount(string kind, string operation, string severity, bool covered)
    {
        var request = new GuardRequest { Kind = kind, Operation = operation, RuleId = "R", RequestedBy = "someone" };
        Assert.Equal(covered, ApproverGrantScope.CoversGuard(Grant(), request, new GuardRule { Id = "R", Severity = severity }));
    }

    [Fact]
    public void Grant_DoesNotCoverAGuardRequestOfTheGrantor_OrWithoutItsRule()
    {
        var request = new GuardRequest { Kind = GuardRequestKinds.Operation, Operation = GuardOperations.SettingSaving, RuleId = "R", RequestedBy = "officer" };
        Assert.False(ApproverGrantScope.CoversGuard(Grant(), request, new GuardRule { Id = "R", Severity = "medium" }));
        request.RequestedBy = "someone";
        Assert.False(ApproverGrantScope.CoversGuard(Grant(), request, null));
    }

    // ---------- The grant service ----------

    [Fact]
    public async Task Grants_CountOnlyWhilePreviewFeaturesAreOn_AndUntilTheyEndOrAreRevoked()
    {
        var (service, db, settings) = NewService(previewOn: true);
        db.ApproverGrants.AddRange(
            Row("active", "u1", Now.AddDays(3)),
            Row("expired", "u2", Now.AddMinutes(-1)),
            Row("revoked", "u3", Now.AddDays(3), revoked: true));
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["active"], (await service.GetActiveAsync()).Select(g => g.Id));
        Assert.Equal("active", (await service.GetActiveForUserAsync("u1"))?.Id);
        Assert.Null(await service.GetActiveForUserAsync("u2"));
        Assert.Null(await service.GetActiveForUserAsync("u3"));

        settings.PreviewOn = false;
        Assert.Empty(await service.GetActiveAsync());
        Assert.Null(await service.GetActiveForUserAsync("u1"));
    }

    [Theory]
    [InlineData(false, "u2", 7, "holiday", "preview feature")]
    [InlineData(true, "me", 7, "holiday", "yourself")]
    [InlineData(true, "u2", 0, "holiday", "1 to 30 days")]
    [InlineData(true, "u2", 31, "holiday", "1 to 30 days")]
    [InlineData(true, "u2", 7, "  ", "Say why")]
    [InlineData(true, "", 7, "holiday", "Choose the person")]
    public async Task Grant_IsRefused_WithoutPreview_ForOneself_OrOutsideTheLimits(bool previewOn, string userId, int days, string reason, string message)
    {
        var (service, _, _) = NewService(previewOn);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.GrantAsync(new ApproverGrantRequest { UserId = userId, Days = days, Reason = reason }, "me", "officer"));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public async Task Revoke_EndsTheGrantAtOnce()
    {
        var (service, db, _) = NewService(previewOn: true);
        db.ApproverGrants.Add(Row("g", "u1", Now.AddDays(3)));
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);

        var revoked = await service.RevokeAsync("g", "officer");

        Assert.Equal("officer", revoked.RevokedBy);
        Assert.Null(await service.GetActiveForUserAsync("u1"));
    }

    // ---------- Impact and combinations in rule packs ----------

    [Fact]
    public void BuiltinPack_SaysWhomEachFixAffects_AndWhichFindingsAreWorseTogether()
    {
        var controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

        Assert.All(controls, c => Assert.Contains(c.Impact, new[] { "none", "admins", "everyone" }));
        Assert.Equal("everyone", controls.Single(c => c.Id == "VC-IAM-001").Impact);
        var swagger = controls.Single(c => c.Id == "VC-APP-003");
        Assert.Equal(["VC-IAM-004"], swagger.WorseWith.Select(w => w.Control));
        Assert.False(string.IsNullOrWhiteSpace(swagger.WorseWith[0].Text));
    }

    // ---------- A finding names the problem, the control the goal ----------

    [Fact]
    public void BuiltinPack_NamesTheProblemOfEveryControl()
    {
        var controls = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

        Assert.All(controls, c => Assert.False(string.IsNullOrWhiteSpace(c.Problem), c.Id));
        Assert.All(controls, c => Assert.NotEqual(c.Title, c.Problem));
        Assert.Equal("Security Guard only records risky changes (Observe mode)", controls.Single(c => c.Id == "VC-IAM-011").FindingTitle("Installation"));
        Assert.Equal("Microsoft.Bcl.Cryptography 10.0.0 has a known vulnerability",
            controls.Single(c => c.Id == "VC-SC-001").FindingTitle("Microsoft.Bcl.Cryptography 10.0.0"));
    }

    [Fact]
    public void FindingTitle_IsTheControlTitle_WhenThePackNamesNoProblem()
    {
        Assert.Equal("Rule holds", new Control { Title = "Rule holds" }.FindingTitle("x"));
        Assert.Equal("API key ? is old", new Control { Title = "t", Problem = "API key {asset} is old" }.FindingTitle(null));
    }

    [Fact]
    public void Pack_WithAProblem_Parses()
    {
        var control = RulePackParser.Parse(Pack("    problem: \"x\"")).Controls.Single();
        Assert.Equal("x", control.Problem);
    }

    [Fact]
    public void Pack_WithATooLongProblem_IsRejected()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse(Pack("    problem: " + new string('x', 257))));
        Assert.Contains("problem is longer", ex.Message);
    }

    private static string Pack(string extra) => $$"""
        apiVersion: securityposture.virtocommerce.com/v1
        kind: RulePack
        metadata: { id: t, version: 1.0.0 }
        controls:
          - id: VC-T-1
            title: T
            category: Configuration
            severity: low
        {{extra}}
            check: { facts: [configuration], cel: "true" }
        """;

    [Theory]
    [InlineData("    impact: sometimes", "impact 'sometimes'")]
    [InlineData("    worseWith:\n      - { control: VC-T-1, text: \"self\" }", "names another control")]
    [InlineData("    worseWith:\n      - { control: VC-T-2 }", "needs a text")]
    public void Pack_WithAWrongImpactOrCombination_IsRejected(string extra, string message)
    {
        var yaml = $$"""
            apiVersion: securityposture.virtocommerce.com/v1
            kind: RulePack
            metadata: { id: t, version: 1.0.0 }
            controls:
              - id: VC-T-1
                title: T
                category: Configuration
                severity: low
            {{extra}}
                check: { facts: [configuration], cel: "true" }
            """;
        var ex = Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse(yaml));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public void PackUpdate_ReportsAChangedImpact()
    {
        var before = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.Single(c => c.Id == "VC-SES-001");
        var after = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.Single(c => c.Id == "VC-SES-001");
        after.Impact = "everyone";

        Assert.Equal(["impact"], RuleSourceService.ChangedParts(before, after));
    }

    // ---------- helpers ----------

    private static ApproverGrantEntity Row(string id, string userId, DateTime until, bool revoked = false) => new()
    {
        Id = id, UserId = userId, UserName = userId, ValidUntil = until, Reason = "r", GrantedBy = "officer", CreatedDate = Now.AddDays(-1),
        RevokedDate = revoked ? Now.AddHours(-1) : null, RevokedBy = revoked ? "officer" : null,
    };

    private static (ApproverGrantService Service, SecurityPostureDbContext Db, PreviewSettings Settings) NewService(bool previewOn)
    {
        var db = new SecurityPostureDbContext(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
        var settings = new PreviewSettings { PreviewOn = previewOn };
        // the user lookup isn't reached by these tests: every refusal comes before it
        return (new ApproverGrantService(db, settings, scopeFactory: null, new FixedClock()), db, settings);
    }

    private sealed class FixedClock : ISecurityPostureClock
    {
        public DateTime UtcNow => Now;
    }

    private sealed class PreviewSettings : ISettingsManager
    {
        public bool PreviewOn { get; set; }

        public Task<ObjectSettingEntry> GetObjectSettingAsync(string name, string objectType = null, string objectId = null) =>
            Task.FromResult(new ObjectSettingEntry
            {
                Name = name, ValueType = SettingValueType.Boolean, DefaultValue = false,
                Value = name == ModuleConstants.Settings.General.PreviewFeatures.Name ? PreviewOn : null,
            });

        public async Task<IEnumerable<ObjectSettingEntry>> GetObjectSettingsAsync(IEnumerable<string> names, string objectType = null, string objectId = null)
        {
            var result = new List<ObjectSettingEntry>();
            foreach (var name in names) result.Add(await GetObjectSettingAsync(name, objectType, objectId));
            return result;
        }

        public Task SaveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public Task RemoveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public IEnumerable<SettingDescriptor> AllRegisteredSettings => [];
        public void RegisterSettings(IEnumerable<SettingDescriptor> settings, string moduleId = null) { }
        public void RegisterSettingsForType(IEnumerable<SettingDescriptor> settings, string typeName) { }
        public IEnumerable<SettingDescriptor> GetSettingsForType(string typeName) => [];
        public IDictionary<string, string[]> GetSettingTypeAssignments() => new Dictionary<string, string[]>();
    }
}

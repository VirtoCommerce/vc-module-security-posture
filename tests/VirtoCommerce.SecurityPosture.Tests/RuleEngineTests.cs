using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

public class RuleEngineTests
{
    private static string Rules(params string[] parts) => Path.Combine([AppContext.BaseDirectory, "rules", .. parts]);

    private static IDictionary<string, object> Facts(string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Rules("facts", file)));
        return (IDictionary<string, object>)FactJson.FromElement(doc.RootElement);
    }

    private static IList<Control> BuiltinControls() => RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls;

    [Fact]
    public void BuiltinPack_ParsesAndEqualsTheTemplateInRules()
    {
        var embedded = RuleSourceService.ReadEmbedded("vc-best-practices.yaml");
        var template = File.ReadAllText(Rules("packs", "vc-best-practices.yaml"));
        var pack = RulePackParser.Parse(embedded);

        Assert.Equal("vc-best-practices", pack.Id);
        Assert.Equal(template.ReplaceLineEndings(), embedded.ReplaceLineEndings());
        Assert.True(pack.Controls.Count >= 20);
        Assert.All(pack.Controls, c => Assert.False(string.IsNullOrEmpty(c.Category)));
    }

    [Fact]
    public void Parser_RefusesActionsTheModuleDoesntHave()
    {
        const string pack = """
            apiVersion: securityposture.virtocommerce.com/v1
            kind: RulePack
            metadata: { id: evil, version: 1.0.0, publisher: x }
            controls:
              - id: EVIL-001
                title: Runs a script
                category: Hosting
                severity: high
                appliesTo: { asset: installation }
                check: { facts: [installation], cel: "true" }
                remediation: { kind: automatic, action: { type: runScript, value: "rm -rf /" } }
            """;
        var ex = Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse(pack));
        Assert.Contains("not built into the module", ex.Message);
    }

    [Fact]
    public void Parser_RefusesSomethingThatIsNotARulePack()
    {
        Assert.Throws<InvalidOperationException>(() => RulePackParser.Parse("kind: Deployment"));
    }

    [Theory]
    [InlineData("2026.12.2", "2026.12.1", 1)]
    [InlineData("2026.12.10", "2026.12.9", 1)]
    [InlineData("3.1006.0", "3.1010.0", -1)]
    [InlineData("1.0.0", "1.0.0", 0)]
    public void CompareVersions_ComparesNumerically(string a, string b, int expected)
    {
        Assert.Equal(expected, Math.Sign(RulePackParser.CompareVersions(a, b)));
    }

    [Fact]
    public void DefaultProductionSettings_FailTheProductionControls()
    {
        var evaluator = new CelRuleEvaluator();
        var facts = Facts("example-default-production.json");
        var controls = BuiltinControls().ToDictionary(c => c.Id);

        Outcome("VC-APP-003", CheckOutcome.Fail);
        Outcome("VC-IAM-001", CheckOutcome.Fail);
        Outcome("VC-IAM-003", CheckOutcome.Fail);
        Outcome("VC-SES-001", CheckOutcome.Fail);
        Outcome("VC-AUD-001", CheckOutcome.Fail);

        // unused keys are turned off (VC-API-001), old keys in use are replaced (VC-API-003): each key fails one at most
        var unused = evaluator.Evaluate(controls["VC-API-001"], facts, null).ToDictionary(r => r.AssetKey, r => r.Outcome);
        Assert.Equal(CheckOutcome.Pass, unused["key-erp"]);
        Assert.Equal(CheckOutcome.Pass, unused["key-pim"]);
        Assert.Equal(CheckOutcome.Fail, unused["key-old"]);
        var old = evaluator.Evaluate(controls["VC-API-003"], facts, null).ToDictionary(r => r.AssetKey, r => r.Outcome);
        Assert.Equal(CheckOutcome.Fail, old["key-erp"]);
        Assert.Equal(CheckOutcome.Pass, old["key-pim"]);
        Assert.Equal(CheckOutcome.Pass, old["key-old"]);

        void Outcome(string id, CheckOutcome expected) =>
            Assert.All(evaluator.Evaluate(controls[id], facts, null), r => Assert.Equal(expected, r.Outcome));
    }

    [Fact]
    public void HardenedSettings_PassTheSameControls()
    {
        var evaluator = new CelRuleEvaluator();
        var facts = Facts("example-hardened-production.json");
        var controls = BuiltinControls().ToDictionary(c => c.Id);

        foreach (var id in new[] { "VC-APP-003", "VC-APP-004", "VC-IAM-001", "VC-IAM-002", "VC-IAM-003", "VC-SES-001", "VC-AUD-001", "VC-MFA-001", "VC-AI-001" })
        {
            Assert.All(evaluator.Evaluate(controls[id], facts, null), r => Assert.Equal(CheckOutcome.Pass, r.Outcome));
        }
    }

    [Theory]
    [InlineData(1, 2, true, 0, true)]   // an officer and two approvers in separate roles
    [InlineData(1, 1, false, 0, false)] // the only approver is the officer: nothing could be approved
    [InlineData(0, 1, false, 0, false)] // nobody runs the posture
    [InlineData(1, 0, false, 0, false)] // nobody can approve
    [InlineData(1, 2, true, 1, false)]  // a role holds both manage and approve
    public void SecurityRoles_NeedAnOfficerAndASeparateApprover(long officers, long approvers, bool separate, long rolesWithBoth, bool passes)
    {
        var facts = Facts("example-hardened-production.json");
        facts["identity"] = new Dictionary<string, object>((IDictionary<string, object>)facts["identity"])
        {
            ["securityRoles"] = new Dictionary<string, object>
            {
                ["officers"] = officers, ["approvers"] = approvers, ["separateApprover"] = separate, ["rolesWithManageAndApprove"] = rolesWithBoth,
            },
        };
        var control = BuiltinControls().First(c => c.Id == "VC-IAM-010");

        Assert.All(new CelRuleEvaluator().Evaluate(control, facts, null), r => Assert.Equal(passes ? CheckOutcome.Pass : CheckOutcome.Fail, r.Outcome));
    }

    [Theory]
    [InlineData("Off", false)]
    [InlineData("Observe", false)]
    [InlineData("Protect", true)]
    public void SecurityGuard_IsInProtectMode(string mode, bool passes)
    {
        var facts = Facts("example-hardened-production.json");
        var settings = (IDictionary<string, object>)facts["settings"];
        settings["global"] = new Dictionary<string, object>((IDictionary<string, object>)settings["global"]) { ["SecurityPosture.Guard.Mode"] = mode };
        var control = BuiltinControls().First(c => c.Id == "VC-IAM-011");

        Assert.All(new CelRuleEvaluator().Evaluate(control, facts, null), r => Assert.Equal(passes ? CheckOutcome.Pass : CheckOutcome.Fail, r.Outcome));
    }

    [Fact]
    public void ProfileParameters_OverrideThePack()
    {
        var evaluator = new CelRuleEvaluator();
        var facts = Facts("example-hardened-production.json"); // 3 administrators
        var control = BuiltinControls().First(c => c.Id == "VC-IAM-005"); // pack allows 5

        Assert.Equal(CheckOutcome.Pass, evaluator.Evaluate(control, facts, null).Single().Outcome);
        var stricter = new ProfileOverride { ControlId = "VC-IAM-005", Parameters = new Dictionary<string, object> { ["maxAdministrators"] = 2L } };
        Assert.Equal(CheckOutcome.Fail, evaluator.Evaluate(control, facts, stricter).Single().Outcome);
    }

    [Fact]
    public void ListCheck_NamesTheFailingItems()
    {
        var evaluator = new CelRuleEvaluator();
        var control = BuiltinControls().First(c => c.Id == "VC-AI-002");
        var facts = new Dictionary<string, object>
        {
            ["mcp"] = FactJson.Normalize(new
            {
                tools = new object[]
                {
                    new { name = "get_order", readOnly = true, requiresApproval = false, enabled = true },
                    new { name = "update_price", readOnly = false, requiresApproval = false, enabled = true },
                    new { name = "delete_user", readOnly = false, requiresApproval = false, enabled = true },
                    new { name = "approve_quote", readOnly = false, requiresApproval = true, enabled = true },
                },
            }),
        };

        var result = evaluator.Evaluate(control, facts, null).Single();

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal("update_price, delete_user", result.Evidence["failing"]);
        Assert.True(BuiltinControls().All(c => !string.IsNullOrEmpty(c.Description)), "every built-in control explains why it matters");
    }

    [Fact]
    public void Regression_SaysWhatChanged()
    {
        var passing = JsonSerializer.Serialize(new Dictionary<string, object> { ["settings.global.Mfa.Enabled"] = true, ["modules.mfa"] = "3.1007.0" });
        var failing = new Dictionary<string, object> { ["settings.global.Mfa.Enabled"] = false, ["modules.mfa"] = "3.1007.0" };

        Assert.Equal("settings.global.Mfa.Enabled was true, now false", EvidenceChange.Describe(passing, failing));
        Assert.Null(EvidenceChange.Describe(passing, new Dictionary<string, object>(failing) { ["settings.global.Mfa.Enabled"] = true }));
        Assert.Null(EvidenceChange.Describe(null, failing));
    }

    [Fact]
    public void PackUpdate_ReportsOnlyTheControlsThatReallyChanged()
    {
        var before = RulePackParser.Parse(RuleSourceService.ReadEmbedded("vc-best-practices.yaml")).Controls.ToDictionary(c => c.Id);
        var updatedYaml = RuleSourceService.ReadEmbedded("vc-best-practices.yaml")
            .Replace("version: 2026.12.12", "version: 2026.12.13")
            .Replace("title: \"Backoffice sessions end after 15 minutes without activity\"", "title: \"Backoffice sessions end after 15 minutes idle\"");
        var after = RulePackParser.Parse(updatedYaml).Controls.ToDictionary(c => c.Id);

        var changed = after.Keys.Where(id => RuleSourceService.ChangedParts(before[id], after[id]).Count > 0).ToList();

        Assert.Equal(["VC-SES-001"], changed);
        Assert.Equal(["title"], RuleSourceService.ChangedParts(before["VC-SES-001"], after["VC-SES-001"]));
    }

    [Fact]
    public void ChangeRun_WithTheSameOutcomes_HasTheSameSignature()
    {
        CheckResult R(string id, string key, CheckOutcome outcome, string detail) =>
            new() { ControlId = id, AssetType = "installation", AssetKey = key, Outcome = outcome, Detail = detail };

        var previous = new[] { R("VC-IAM-001", "installation", CheckOutcome.Pass, "a"), R("VC-APP-003", "installation", CheckOutcome.Fail, "b") };
        // other order and other details (evidence values no control decides on): nothing changed
        var same = new[] { R("VC-APP-003", "installation", CheckOutcome.Fail, "c"), R("VC-IAM-001", "installation", CheckOutcome.Pass, "d") };
        var regressed = new[] { R("VC-IAM-001", "installation", CheckOutcome.Fail, "a"), R("VC-APP-003", "installation", CheckOutcome.Fail, "b") };

        Assert.Equal(AssessmentService.OutcomeSignature(previous), AssessmentService.OutcomeSignature(same));
        Assert.NotEqual(AssessmentService.OutcomeSignature(previous), AssessmentService.OutcomeSignature(regressed));
    }

    [Fact]
    public void BrokenExpression_IsAnErrorNotAPass()
    {
        var evaluator = new CelRuleEvaluator();
        var control = new Control { Id = "X-1", Check = new ControlCheck { Cel = "identity.password.requiredLength >= " }, AppliesTo = new ControlScope() };
        var result = evaluator.Evaluate(control, new Dictionary<string, object>(), null).Single();
        Assert.Equal(CheckOutcome.Error, result.Outcome);
    }

    [Fact]
    public void Evidence_NeverContainsSecretSettings()
    {
        var evaluator = new CelRuleEvaluator();
        var facts = Facts("example-default-production.json");
        facts["settings"] = new Dictionary<string, object>
        {
            ["global"] = new Dictionary<string, object> { ["VirtoCommerce.Platform.Security.SignInLogRetentionDays"] = 30L },
            ["secretsSet"] = new Dictionary<string, object> { ["Smtp.Password"] = true },
        };
        var control = BuiltinControls().First(c => c.Id == "VC-AUD-001");
        var result = evaluator.Evaluate(control, facts, null).Single();
        Assert.DoesNotContain(result.Evidence.Keys, k => k.Contains("secret", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Score_WeighsSeverityAndAllAssets()
    {
        var controls = new List<Control>
        {
            new() { Id = "A", Category = "IdentityAccess", Severity = "critical" },
            new() { Id = "B", Category = "IdentityAccess", Severity = "low" },
            new() { Id = "C", Category = "ApiIntegrations", Severity = "high" },
        };
        var assessment = new Assessment
        {
            Results =
            [
                new() { ControlId = "A", AssetKey = "installation", Outcome = CheckOutcome.Pass },
                new() { ControlId = "B", AssetKey = "installation", Outcome = CheckOutcome.Fail },
                new() { ControlId = "C", AssetKey = "k1", Outcome = CheckOutcome.Pass },
                new() { ControlId = "C", AssetKey = "k2", Outcome = CheckOutcome.Fail },
            ],
        };
        ScoreCalculator.Apply(assessment, controls, new Profile());

        // earned 10 of 16 (critical 10 + low 1 + high 5; C fails because one key fails)
        Assert.Equal(63, assessment.Score);
        Assert.Equal(91, assessment.ScoreByCategory["IdentityAccess"]);
        Assert.Equal(0, assessment.ScoreByCategory["ApiIntegrations"]);
        Assert.Equal(1, assessment.Passed);
        Assert.Equal(2, assessment.Failed);
    }

    [Fact]
    public void ScoreBreakdown_SaysWhatAcceptedRisksHoldBack()
    {
        var controls = new List<Control>
        {
            new() { Id = "A", Category = "IdentityAccess", Severity = "critical" },
            new() { Id = "B", Category = "IdentityAccess", Severity = "low" },
            new() { Id = "C", Category = "ApiIntegrations", Severity = "high" },
        };
        List<CheckResult> results =
        [
            new() { ControlId = "A", AssetKey = "installation", Outcome = CheckOutcome.Pass },
            new() { ControlId = "B", AssetKey = "installation", Outcome = CheckOutcome.Fail },
            new() { ControlId = "C", AssetKey = "k1", Outcome = CheckOutcome.Pass },
            new() { ControlId = "C", AssetKey = "k2", Outcome = CheckOutcome.Fail },
        ];

        // C's failing key is an accepted risk: the score is 10 of 16 (63), with C it would be 15 of 16 (94)
        var breakdown = ScoreCalculator.Explain(results, controls, new Profile(), new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "c" });

        Assert.Equal(10, breakdown.PointsEarned);
        Assert.Equal(16, breakdown.PointsPossible);
        Assert.Equal(1, breakdown.AcceptedChecks);
        Assert.Equal(31, breakdown.HeldByAcceptedRisks);
        Assert.Equal(6, breakdown.HeldByOther);
    }

    [Fact]
    public void Score_WeighsAnAdvisoryFailureAsItsAdvisory_UnlessTheProfileOverridesIt()
    {
        var controls = new List<Control>
        {
            new() { Id = "A", Category = "IdentityAccess", Severity = "critical" },
            new() { Id = "VC-SC-001", Category = "ModulesSupplyChain", Severity = "from-advisory" },
        };
        Assessment Run(Profile profile)
        {
            var assessment = new Assessment
            {
                Results =
                [
                    new() { ControlId = "A", AssetKey = "installation", Outcome = CheckOutcome.Pass },
                    new()
                    {
                        ControlId = "VC-SC-001", AssetKey = "Lib.A", Outcome = CheckOutcome.Fail,
                        Evidence = new Dictionary<string, object> { ["advisory.severity"] = "Medium" },
                    },
                ],
            };
            ScoreCalculator.Apply(assessment, controls, profile);
            return assessment;
        }

        // a Medium advisory costs Medium points (2), as its finding says: 10 of 12
        Assert.Equal(83, Run(new Profile()).Score);
        // the profile's override wins over the advisory: Low (1), 10 of 11
        var low = new Profile { Overrides = [new ProfileOverride { ControlId = "VC-SC-001", Severity = "Low" }] };
        Assert.Equal(91, Run(low).Score);
        Assert.Equal(Severity.Low, ScoreCalculator.FailureSeverity(new CheckResult
        {
            ControlId = "VC-SC-001", Outcome = CheckOutcome.Fail, Evidence = new Dictionary<string, object> { ["advisory.severity"] = "Medium" },
        }, controls[1], low));
    }

    [Theory]
    [InlineData(3, 1120, 0, true)]
    [InlineData(3, 1119, 0, true)]
    [InlineData(3, 1118, 5, false)]
    [InlineData(3, 1076, 33, true)]
    [InlineData(3, 1076, 32, false)]
    [InlineData(3, 1039, 99, false)]
    public void SecureSettingsAreMasked_FromEdge3_1119_AndStable16Hotfix33(int major, int minor, int patch, bool masked)
    {
        Assert.Equal(masked, VirtoCommerce.SecurityPosture.Data.Facts.DataFactProvider.MasksSecureSettings(major, minor, patch));
    }

    [Fact]
    public void AdvisoryMatcher_FindsOnlyAffectedVersions()
    {
        var control = new Control { Id = "VC-SC-001", Check = new ControlCheck { Kind = "advisory" }, AppliesTo = new ControlScope { Asset = "package" } };
        var advisories = new List<Advisory> { new() { Id = "GHSA-1", PackageName = "Lib.A", Introduced = "1.0.0", Fixed = "1.2.0", Severity = Severity.High } };
        IDictionary<string, object> Pkg(string version) => new Dictionary<string, object>
        {
            ["packages"] = new List<object> { new Dictionary<string, object> { ["name"] = "Lib.A", ["version"] = version } },
        };

        Assert.Equal(CheckOutcome.Fail, AdvisoryMatcher.Match(control, Pkg("1.1.5"), advisories).Single().Outcome);
        Assert.Equal(CheckOutcome.Pass, AdvisoryMatcher.Match(control, Pkg("1.2.0"), advisories).Single().Outcome);
        Assert.Equal(CheckOutcome.Pass, AdvisoryMatcher.Match(control, Pkg("0.9.0"), advisories).Single().Outcome);
    }

    [Theory]
    [InlineData(">= 3.0.0, < 3.1.5", null, "3.0.0", "3.1.5")]
    [InlineData("< 2.0.1", "2.0.1", null, "2.0.1")]
    [InlineData("<= 1.4.0", null, null, null)]
    public void GitHubRanges_AreParsed(string range, string patched, string introduced, string fixedIn)
    {
        var (i, f) = SourceReader.ParseRange(range, patched);
        Assert.Equal(introduced, i);
        Assert.Equal(fixedIn, f);
    }

    [Fact]
    public void OsvRecords_AreRead()
    {
        var advisories = new List<Advisory>();
        SourceReader.AddOsvRecord(File.ReadAllText(Rules("advisories", "osv", "VCSA-2026-EXAMPLE-0001.json")), advisories, null);
        var a = Assert.Single(advisories);
        Assert.Equal("VirtoCommerce.CatalogModule.Core", a.PackageName);
        Assert.Equal("3.1010.0", a.Fixed);
        // the finding of a library this advisory covers shows its details under Why it matters
        Assert.StartsWith("Fictional advisory", a.Details);
    }

    [Fact]
    public void FactOverlay_MergesDictionariesAndReplacesLists()
    {
        var target = FactJson.Normalize(new { identity = new { password = new { requiredLength = 8, requireDigit = false } }, apiKeys = new[] { new { id = "a" } } });
        var overlay = FactJson.Normalize(new { identity = new { password = new { requiredLength = 12 } }, apiKeys = Array.Empty<object>() });
        FactJson.Merge(target, overlay);
        var password = (IDictionary<string, object>)((IDictionary<string, object>)target["identity"])["password"];
        Assert.Equal(12L, Convert.ToInt64(password["requiredLength"]));
        Assert.False((bool)password["requireDigit"]);
        Assert.Empty((IList<object>)target["apiKeys"]);
    }
}

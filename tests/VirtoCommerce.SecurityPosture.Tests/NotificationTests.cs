using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.NotificationsModule.Core.Model.Search;
using VirtoCommerce.NotificationsModule.Core.Services;
using VirtoCommerce.NotificationsModule.LiquidRenderer;
using VirtoCommerce.NotificationsModule.LiquidRenderer.Filters;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Notifications;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Notifications;
using Xunit;
using NotificationSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Notifications;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>
/// Security emails: who receives them (roles first, administrators while nobody holds a role, the settings' addresses as
/// an extension), which findings and guard events make an email, the digests, and the templates as the Notifications
/// module renders them.
/// </summary>
public class NotificationTests
{
    // ---------- recipients ----------

    private static readonly NotificationPerson Admin = new() { UserName = "admin", Email = "admin@example.com", IsAdministrator = true };
    private static readonly NotificationPerson Elena = new() { UserName = "elena", Email = "elena@example.com", IsOfficer = true };
    private static readonly NotificationPerson Tomas = new() { UserName = "tomas", Email = "tomas@example.com", IsApprover = true };
    private static readonly NotificationPerson Locked = new() { UserName = "gone", Email = "gone@example.com", IsOfficer = true, IsLocked = true };

    [Fact]
    public void Officers_GetTheFindings_ApproversDoNot()
    {
        var to = NotificationRecipientService.Choose([Admin, Elena, Tomas], NotificationAudience.Officers, null, []);

        Assert.Equal(["elena@example.com"], to.Select(r => r.Email));
        Assert.Equal([NotificationRecipientSources.Officer], to[0].Sources);
    }

    [Fact]
    public void WhileNobodyHoldsTheRole_AdministratorsGetTheEmails()
    {
        var to = NotificationRecipientService.Choose([Admin, Tomas], NotificationAudience.Officers, null, []);

        Assert.Equal(["admin"], to.Select(r => r.UserName));
        Assert.Equal([NotificationRecipientSources.Administrator], to[0].Sources);
    }

    [Fact]
    public void LockedPeople_AndPeopleWithoutAnAddress_GetNothing()
    {
        var noEmail = new NotificationPerson { UserName = "noemail", IsOfficer = true };
        var to = NotificationRecipientService.Choose([Locked, noEmail, Elena], NotificationAudience.Officers, null, []);

        Assert.Equal(["elena"], to.Select(r => r.UserName));
    }

    [Fact]
    public void SettingsAddresses_ExtendTheRoles_OneEmailPerAddress()
    {
        var to = NotificationRecipientService.Choose([Elena, Tomas, Locked], NotificationAudience.OfficersAndApprovers, null,
            ["soc@example.com", "ELENA@example.com", "gone@example.com"]);

        Assert.Equal(["elena@example.com", "tomas@example.com", "soc@example.com"], to.Select(r => r.Email));
        Assert.Equal([NotificationRecipientSources.Officer, NotificationRecipientSources.Setting], to[0].Sources);
        // an address of the settings that belongs to a locked user is skipped
        Assert.DoesNotContain(to, r => r.Email == "gone@example.com");
        Assert.Null(to[2].UserName);
    }

    [Fact]
    public void ARequest_GoesToTheOtherApprovers_NotToItsAuthor()
    {
        var other = new NotificationPerson { UserName = "anna", Email = "anna@example.com", IsApprover = true };
        var to = NotificationRecipientService.Choose([Tomas, other], NotificationAudience.Approvers, "TOMAS", []);

        Assert.Equal(["anna"], to.Select(r => r.UserName));
    }

    [Fact]
    public void TheSettingsAddresses_AreParsedLeniently()
    {
        Assert.Equal(["a@example.com", "b@example.com", "c@example.com"],
            NotificationRecipientService.ParseAddresses(" a@example.com, b@example.com;c@example.com\nnot-an-address A@example.com "));
        Assert.Empty(NotificationRecipientService.ParseAddresses(null));
    }

    [Theory]
    [InlineData("SecurityPosture.Notifications.Enabled")]
    [InlineData("SecurityPosture.Notifications.AdditionalRecipients")]
    [InlineData("SecurityPosture.Guard.TrustedClients")]
    public void TheEmailSettings_AreGuardedLikeTheGuardsOwn(string name) =>
        // in Protect, turning the emails off or adding an address needs an operator (VC-GUARD-014)
        Assert.True(VirtoCommerce.SecurityPosture.Data.Guard.Enforcement.GuardPrivileges.IsGuardSetting(name));

    // ---------- guard requests ----------

    [Fact]
    public void GuardRequests_MakeTheRightEmail()
    {
        static GuardRequest Request(string kind, GuardRequestState state, object emergency = null) => new()
        {
            Kind = kind, State = state,
            New = emergency is null ? null : new Dictionary<string, object> { [GuardRequestKeys.Emergency] = emergency },
        };

        Assert.Equal(SecurityMailKinds.GuardAccessRequested, SecurityNotifier.MailKindOf(Request(GuardRequestKinds.Access, GuardRequestState.Pending)));
        Assert.Equal(SecurityMailKinds.GuardLeaveProtectRequested, SecurityNotifier.MailKindOf(Request(GuardRequestKinds.LowerMode, GuardRequestState.Pending)));
        Assert.Equal(SecurityMailKinds.GuardEmergencyAccess, SecurityNotifier.MailKindOf(Request(GuardRequestKinds.Access, GuardRequestState.Approved, true)));
        // read back from the database the flag is a JsonElement
        Assert.Equal(SecurityMailKinds.GuardEmergencyAccess, SecurityNotifier.MailKindOf(Request(GuardRequestKinds.Access, GuardRequestState.Approved, JsonDocument.Parse("true").RootElement)));
        Assert.Null(SecurityNotifier.MailKindOf(Request(GuardRequestKinds.Access, GuardRequestState.Approved, false)));
        Assert.Null(SecurityNotifier.MailKindOf(Request(GuardRequestKinds.Access, GuardRequestState.Rejected)));
    }

    // ---------- findings and digests ----------

    private static readonly DateTime Start = new(2026, 12, 22, 3, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task AnAssessment_EmailsItsNewCriticalAndHighFindings_MediumWaits()
    {
        using var env = new Env();
        env.Finding("f1", Severity.Critical, "Opened", Start.AddSeconds(5));
        env.Finding("f2", Severity.High, "Regressed", Start.AddSeconds(6), state: FindingState.Regressed);
        env.Finding("f3", Severity.Medium, "Opened", Start.AddSeconds(7));
        env.Finding("old", Severity.Critical, "Opened", Start.AddDays(-3));
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await env.Notifier.NotifyAssessmentAsync(Assessment());

        var mail = Assert.IsType<SecurityFindingsMail>(Assert.Single(env.Mailer.Sent).Mail);
        Assert.Equal(["f1", "f2"], mail.Findings.Select(f => f.Id));
        Assert.Equal((1, 1), (mail.Critical, mail.High));
        Assert.True(mail.Findings[1].Regressed);
        Assert.Equal(["elena@example.com"], env.Mailer.Sent[0].To);
    }

    [Fact]
    public async Task MinSeverityCritical_LeavesHighOut()
    {
        using var env = new Env();
        env.Settings[NotificationSettings.MinSeverity.Name] = "Critical";
        env.Finding("f2", Severity.High, "Opened", Start.AddSeconds(6));
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await env.Notifier.NotifyAssessmentAsync(Assessment());

        Assert.Empty(env.Mailer.Sent);
    }

    [Fact]
    public async Task NothingIsSent_WithTheSettingOff_OrWithoutTheNotificationsModule()
    {
        using var env = new Env();
        env.Finding("f1", Severity.Critical, "Opened", Start.AddSeconds(5));
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        env.Settings[NotificationSettings.Enabled.Name] = false;
        await env.Notifier.NotifyAssessmentAsync(Assessment());
        env.Settings[NotificationSettings.Enabled.Name] = true;
        env.Mailer.Available = false;
        await env.Notifier.NotifyAssessmentAsync(Assessment());

        Assert.Empty(env.Mailer.Sent);
    }

    [Fact]
    public async Task TheDailyDigest_CarriesMediumFindings_AndProtectStatistics()
    {
        using var env = new Env();
        env.Settings[ModuleConstants.Settings.Guard.Mode.Name] = "Protect";
        env.Finding("m1", Severity.Medium, "Opened", Start);
        env.Finding("c1", Severity.Critical, "Opened", Start);
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Block, GuardMode.Protect, "j.smith", null);
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Block, GuardMode.Protect, "j.smith", null);
        env.GuardEvent("VC-GUARD-007", "Admin API key", GuardAction.Allow, GuardMode.Protect, "admin", GuardService.ReasonPermanentOperator);
        env.GuardEvent("VC-GUARD-007", "Admin API key", GuardAction.Allow, GuardMode.Protect, "ops", GuardService.ReasonAccess + " GR-0001");
        env.GuardEvent("VC-GUARD-007", "Admin API key", GuardAction.Allow, GuardMode.Protect, "ops", GuardService.ReasonEmergencyAccess + " GR-0002");
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        var sent = await env.Notifier.SendDailyDigestAsync(Start.AddHours(5));

        Assert.Equal(2, sent);
        var mail = Assert.IsType<SecurityDigestMail>(env.Mailer.Sent[0].Mail);
        Assert.Equal(["m1"], mail.Findings.Select(f => f.Id));
        Assert.Equal((5, 2, 1, 1, 1), (mail.Guard.Watched, mail.Guard.Blocked, mail.Guard.AllowedForOperators, mail.Guard.AllowedByAccess, mail.Guard.AllowedByEmergencyAccess));
        Assert.Equal("New administrator", Assert.Single(mail.Guard.TopRules).Name);
        Assert.Equal(2, mail.Guard.TopActors[0].Count);
    }

    [Fact]
    public async Task TheDailyDigest_IsNotSent_WhenThereIsNothingToSay()
    {
        using var env = new Env();
        env.Finding("c1", Severity.Critical, "Opened", Start);
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, await env.Notifier.SendDailyDigestAsync(Start.AddHours(5)));
        // Observe statistics come weekly, not daily
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "j.smith", null);
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, await env.Notifier.SendDailyDigestAsync(Start.AddHours(5)));
    }

    [Fact]
    public async Task TheWeeklyDigest_InObserve_CountsWhatProtectWouldHaveStopped()
    {
        using var env = new Env();
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "j.smith", null);
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "j.smith", null, afterTheFact: true);
        env.GuardEvent("VC-GUARD-099", "Only recorded", GuardAction.Notify, GuardMode.Observe, "k.lee", null);
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await env.Notifier.SendWeeklyDigestAsync(Start.AddDays(1));

        var mail = Assert.IsType<SecurityDigestMail>(env.Mailer.Sent[0].Mail);
        Assert.Equal((3, 1), (mail.Guard.Watched, mail.Guard.WouldStop));
        Assert.Equal(SecurityMailKinds.WeeklyDigest, mail.Kind);
        // in Protect the weekly digest stays quiet: the daily one covers it
        env.Mailer.Sent.Clear();
        env.Settings[ModuleConstants.Settings.Guard.Mode.Name] = "Protect";
        Assert.Equal(0, await env.Notifier.SendWeeklyDigestAsync(Start.AddDays(1)));
    }

    [Fact]
    public async Task ABlock_IsEmailedOnce_PerRuleAndPerson_InTheThrottle()
    {
        using var env = new Env();
        var block = new GuardEvent { Action = GuardAction.Block, Mode = GuardMode.Protect, RuleId = "VC-GUARD-002-" + Guid.NewGuid(), RuleTitle = "New administrator", Actor = "j.smith" };

        await env.Notifier.NotifyGuardDecisionAsync(block);
        await env.Notifier.NotifyGuardDecisionAsync(block);
        await env.Notifier.NotifyGuardDecisionAsync(new GuardEvent { Action = GuardAction.Block, Mode = GuardMode.Protect, RuleId = block.RuleId, Actor = "k.lee" });
        // Observe records, it doesn't email
        await env.Notifier.NotifyGuardDecisionAsync(new GuardEvent { Action = GuardAction.Notify, Mode = GuardMode.Observe, RuleId = "x", Actor = "y" });

        Assert.Equal(2, env.Mailer.Sent.Count);
        Assert.All(env.Mailer.Sent, s => Assert.Equal(SecurityMailKinds.GuardBlocked, s.Mail.Kind));
        Assert.Equal(["elena@example.com", "tomas@example.com"], env.Mailer.Sent[0].To);
    }

    [Fact]
    public async Task TheLinks_UseTheBackofficeAddress_OnlyWhenItIsSet()
    {
        using var env = new Env();
        await env.Notifier.SendTestAsync();
        env.Settings[NotificationSettings.BackofficeUrl.Name] = "https://admin.example.com/";
        await env.Notifier.SendTestAsync();
        env.Settings[NotificationSettings.BackofficeUrl.Name] = "javascript:alert(1)";
        await env.Notifier.SendTestAsync();

        Assert.Equal([null, "https://admin.example.com/apps/admin-shell/#/security-posture", null], env.Mailer.Sent.Select(s => s.Mail.Url));
        Assert.True(env.Mailer.Sent[0].Mail.IsTest);
    }

    [Fact]
    public async Task EveryEmail_SaysWhichEnvironmentSentIt_AsTheRibbonDoes()
    {
        // the ribbon's own name wins
        using (var env = new Env("Production", new Dictionary<string, string>
        {
            [NotificationSettings.EnvironmentBannerNameConfigKey] = "EU prod",
            [NotificationSettings.EnvironmentBannerThemeConfigKey] = "prod",
        }))
        {
            await env.Notifier.SendTestAsync();
            var mail = env.Mailer.Sent[0].Mail;
            Assert.Equal(("prod", "EU prod"), (mail.EnvironmentTheme, mail.EnvironmentTag));
            Assert.True(mail.IsProduction);
        }
        // no name: the label from the host, plus the host; the configuration's address wins over the setting's
        using (var env = new Env("Staging", new Dictionary<string, string> { [NotificationSettings.BackofficeUrlConfigKey] = "https://admin-uat.example.com/" }))
        {
            env.Settings[NotificationSettings.BackofficeUrl.Name] = "https://admin.example.com";
            await env.Notifier.SendTestAsync();
            var mail = env.Mailer.Sent[0].Mail;
            Assert.Equal(("staging", "UAT · admin-uat.example.com"), (mail.EnvironmentTheme, mail.EnvironmentTag));
            Assert.Equal("https://admin-uat.example.com/apps/admin-shell/#/security-posture", mail.Url);
        }
        // a production host without "prod" in it: the hosting environment says it is production
        using (var env = new Env("Production"))
        {
            env.Settings[NotificationSettings.BackofficeUrl.Name] = "https://admin.eu-shop.com";
            await env.Notifier.SendTestAsync();
            var mail = env.Mailer.Sent[0].Mail;
            Assert.Equal(("prod", "Production · admin.eu-shop.com"), (mail.EnvironmentTheme, mail.EnvironmentTag));
        }
        // nothing configured: the hosting environment alone
        using (var env = new Env("Development"))
        {
            await env.Notifier.SendTestAsync();
            Assert.Equal(("dev", "Development"), (env.Mailer.Sent[0].Mail.EnvironmentTheme, env.Mailer.Sent[0].Mail.EnvironmentTag));
        }
    }

    [Theory]
    [InlineData("admin.prod.example.com", "prod")]
    [InlineData("localhost", "dev")]
    [InlineData("10.0.0.12", "dev")]
    [InlineData("qa.example.com", "test")]
    [InlineData("staging.example.com", "staging")]
    [InlineData("demo.example.com", "demo")]
    [InlineData("admin.example.com", "default")]
    public void TheTheme_FollowsTheRibbonsRules(string host, string theme) =>
        Assert.Equal(theme, SecurityEnvironment.Detect(host));

    [Fact]
    public async Task InObserve_OperatorsAndTrustedClients_DontCountAsWouldStop()
    {
        using var env = new Env(configuration: new Dictionary<string, string> { ["SecurityPosture:Guard:Operators:0"] = "admin" });
        env.Settings[ModuleConstants.Settings.Guard.TrustedClients.Name] = "erp-sync";
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "admin", null);
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "svc", null, client: "erp-sync");
        env.GuardEvent("VC-GUARD-002", "New administrator", GuardAction.Notify, GuardMode.Observe, "j.smith", null);
        await env.Db.SaveChangesAsync(TestContext.Current.CancellationToken);

        await env.Notifier.SendWeeklyDigestAsync(Start.AddDays(1));

        var mail = Assert.IsType<SecurityDigestMail>(env.Mailer.Sent[0].Mail);
        Assert.Equal((3, 1), (mail.Guard.Watched, mail.Guard.WouldStop));
        Assert.Equal("j.smith", Assert.Single(mail.Guard.TopActors).Name);
    }

    private static Assessment Assessment() => new()
    {
        Id = "a1", State = AssessmentState.Completed, Score = 70, StartedDate = Start, CompletedDate = Start.AddMinutes(1),
    };

    // ---------- templates ----------

    private static readonly string TemplatesFolder = Path.Combine(FindRepoRoot(), "src", "VirtoCommerce.SecurityPosture.Web", "NotificationTemplates");

    public static TheoryData<string> GuardKinds() =>
    [
        SecurityMailKinds.GuardBlocked, SecurityMailKinds.GuardEmergencyAccess,
        SecurityMailKinds.GuardAccessRequested, SecurityMailKinds.GuardLeaveProtectRequested,
    ];

    [Fact]
    public async Task TheFindingsTemplate_Renders_AndEscapes()
    {
        var notification = new SecurityPostureFindingsEmailNotification
        {
            Mail = new SecurityFindingsMail
            {
                Kind = SecurityMailKinds.Findings, Score = 70, ScoreTarget = 85, Critical = 1, High = 0, IsTest = true,
                Findings = [new NotificationFinding { Title = "<script>alert(1)</script>", Severity = "Critical", AssetName = "admin", ControlId = "VC-1", Exploited = true }],
            },
        };

        var (subject, body) = await RenderAsync(notification);

        Assert.Equal("[Test] Security: 1 Critical and 0 High findings to fix", subject);
        Assert.Contains("New findings to fix", body);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", body);
        Assert.DoesNotContain("<script>", body);
        // the escape filter writes the separator as an entity
        Assert.Matches("admin (·|&#183;) VC-1 (·|&#183;) exploited in the wild", body);
        Assert.Contains("This is a test email", body);
        // no back office address: a sentence instead of a button
        Assert.Contains("Open Security in the Virto Commerce back office", body);
        AssertWellFormed(body);
    }

    [Fact]
    public async Task TheEnvironment_LeadsTheSubject_AndBandsTheEmail()
    {
        static SecurityPostureGuardEmailNotification Blocked(string theme, string tag) => new()
        {
            Mail = new SecurityGuardMail { Kind = SecurityMailKinds.GuardBlocked, RuleTitle = "New administrator", Actor = "j.smith", EnvironmentTheme = theme, EnvironmentTag = tag },
        };

        var (productionSubject, productionBody) = await RenderAsync(Blocked("prod", "Production · admin.eu-shop.com"));
        var (stagingSubject, stagingBody) = await RenderAsync(Blocked("staging", "UAT · admin-uat.example.com"));
        var (_, noTagBody) = await RenderAsync(Blocked(null, ""));

        Assert.Equal("[Production · admin.eu-shop.com] Security Guard stopped a change: New administrator", productionSubject);
        Assert.Contains("background-color:#EB8180", productionBody);
        Assert.Contains("color:#501313", productionBody);
        Assert.Equal("[UAT · admin-uat.example.com] Security Guard stopped a change: New administrator", stagingSubject);
        Assert.Contains("background-color:#A5A0E7", stagingBody);
        Assert.DoesNotContain("border-radius:10px 10px 0 0", noTagBody);
        Assert.Contains("border-radius:10px 10px 0 0", productionBody);
        AssertWellFormed(productionBody);
    }

    [Theory]
    [MemberData(nameof(GuardKinds))]
    public async Task TheGuardTemplate_Renders_EveryKind(string kind)
    {
        var notification = new SecurityPostureGuardEmailNotification
        {
            Mail = new SecurityGuardMail
            {
                Kind = kind, Url = "https://admin.example.com/apps/admin-shell/#/security-posture", RuleTitle = "New administrator",
                Summary = "Make the user an administrator", Actor = "j.smith", TargetName = "m.jones", RequestNumber = "GR-0007", Hours = 4,
                ExpiresDate = new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc), ThrottleMinutes = 15,
            },
        };

        var (subject, body) = await RenderAsync(notification);

        Assert.False(string.IsNullOrWhiteSpace(subject));
        Assert.DoesNotContain("Security Guard</h1>", body);
        Assert.Contains("j.smith", body);
        Assert.Contains("href=\"https://admin.example.com/apps/admin-shell/#/security-posture\"", body);
        Assert.Contains("23 Dec 2026, 12:00 UTC", body);
        AssertWellFormed(body);
    }

    [Fact]
    public async Task TheDigestTemplate_Renders_ProtectAndObserve()
    {
        var protect = new SecurityPostureDigestEmailNotification
        {
            Mail = new SecurityDigestMail
            {
                Kind = SecurityMailKinds.DailyDigest, Mode = "Protect", FromDate = Start, ToDate = Start.AddDays(1),
                Findings = [new NotificationFinding { Title = "Long token lifetime", Severity = "Medium" }],
                Guard = new SecurityGuardStatistics { Watched = 4, Blocked = 3, TopRules = [new NotificationCount { Name = "New administrator", Count = 3 }] },
            },
        };
        var observe = new SecurityPostureDigestEmailNotification
        {
            Mail = new SecurityDigestMail
            {
                Kind = SecurityMailKinds.WeeklyDigest, Mode = "Observe", FromDate = Start, ToDate = Start.AddDays(7),
                Guard = new SecurityGuardStatistics { Watched = 6, WouldStop = 2 },
            },
        };

        var (protectSubject, protectBody) = await RenderAsync(protect);
        var (observeSubject, observeBody) = await RenderAsync(observe);

        Assert.Equal("Security digest: 1 new Medium findings, 3 changes stopped", protectSubject);
        Assert.Contains("New Medium findings: 1", protectBody);
        Assert.Contains("Security Guard in Protect", protectBody);
        Assert.Contains("Rules that stopped the most changes", protectBody);
        Assert.Equal("Security Guard this week: 2 changes Protect would have stopped", observeSubject);
        Assert.Contains("Security Guard in Observe", observeBody);
        Assert.DoesNotContain("New Medium findings", observeBody);
        AssertWellFormed(protectBody);
        AssertWellFormed(observeBody);
    }

    [Fact]
    public void TheTemplates_StayUnderGmailsClippingSize()
    {
        foreach (var file in Directory.GetFiles(TemplatesFolder, "*_body.html"))
        {
            Assert.True(new FileInfo(file).Length < 60_000, $"{Path.GetFileName(file)} is too big");
        }
    }

    private static async Task<(string Subject, string Body)> RenderAsync(EmailNotification notification)
    {
        // as the Notifications module sets it up: its script object and its filters
        if (!AbstractTypeFactory<NotificationScriptObject>.AllTypeInfos.Any())
        {
            AbstractTypeFactory<NotificationScriptObject>.RegisterType<NotificationScriptObject>().WithFactory(() => new NotificationScriptObject(null, null));
        }
        var options = new LiquidRenderOptions();
        options.CustomFilterTypes.Add(typeof(StandardFilters));
        options.CustomFilterTypes.Add(typeof(ArrayFilter));
        var renderer = new LiquidTemplateRenderer(Options.Create(options), () => null, new NoLayouts());
        var type = notification.Type;
        var subject = await renderer.RenderAsync(new NotificationRenderContext
        {
            Template = File.ReadAllText(Path.Combine(TemplatesFolder, $"{type}_subject.txt")), Model = notification,
        });
        var body = await renderer.RenderAsync(new NotificationRenderContext
        {
            Template = File.ReadAllText(Path.Combine(TemplatesFolder, $"{type}_body.html")), Model = notification,
        });
        return (subject.Trim(), body);
    }

    private static void AssertWellFormed(string body)
    {
        Assert.DoesNotContain("{{", body);
        Assert.DoesNotContain("{%", body);
        Assert.StartsWith("<!DOCTYPE html>", body);
        Assert.Equal(CountOf(body, "<table"), CountOf(body, "</table>"));
    }

    private static int CountOf(string text, string value)
    {
        var count = 0;
        for (var i = text.IndexOf(value, StringComparison.Ordinal); i >= 0; i = text.IndexOf(value, i + 1, StringComparison.Ordinal))
        {
            count++;
        }
        return count;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "VirtoCommerce.SecurityPosture.sln")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new InvalidOperationException("The repository root was not found");
    }

    private sealed class NoLayouts : INotificationLayoutSearchService
    {
        public Task<NotificationLayoutSearchResult> SearchAsync(NotificationLayoutSearchCriteria criteria, bool clone = true) =>
            Task.FromResult(new NotificationLayoutSearchResult());
    }

    // ---------- the environment ----------

    private sealed class Env : IDisposable
    {
        public SecurityPostureDbContext Db { get; } = new(new DbContextOptionsBuilder<SecurityPostureDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("N")).Options);
        public FakeSettings Settings { get; } = new();
        public FakeMailer Mailer { get; } = new();
        public SecurityNotifier Notifier { get; }

        public Env(string environment = "Production", IDictionary<string, string> configuration = null)
        {
            SecurityNotifier.ResetSent();
            var recipients = new NotificationRecipientService(new FakeDirectory([Admin, Elena, Tomas]), Settings, Mailer);
            var config = new ConfigurationBuilder().AddInMemoryCollection(configuration ?? new Dictionary<string, string>()).Build();
            Notifier = new SecurityNotifier(
                new SecurityMailQueries(Db, new FakeGuardRules(), Settings, config),
                new SecurityMailEnvironment(Settings, config, new FakeHost(environment)),
                recipients, Mailer, Settings, new FixedClock(Start.AddHours(1)), NullLogger<SecurityNotifier>.Instance);
        }

        public void Finding(string id, Severity severity, string eventType, DateTime at, FindingState state = FindingState.Open)
        {
            Db.Findings.Add(new FindingEntity
            {
                Id = id, Fingerprint = id, ControlId = "VC-" + id, Title = "Finding " + id, Severity = (int)severity, State = state.ToString(),
                AssetName = "asset", FirstSeenDate = at, LastSeenDate = at,
            });
            Db.FindingEvents.Add(new FindingEventEntity { Id = Guid.NewGuid().ToString("N"), FindingId = id, Type = eventType, CreatedDate = at });
        }

        public void GuardEvent(string ruleId, string ruleTitle, GuardAction action, GuardMode mode, string actor, string reason, bool afterTheFact = false, string client = null) =>
            Db.GuardEvents.Add(new GuardEventEntity
            {
                Id = Guid.NewGuid().ToString("N"), CreatedDate = Start.AddMinutes(30), Operation = "user.changing", Action = action.ToString(), Level = (int)mode,
                RuleId = ruleId, RuleTitle = ruleTitle, Actor = actor, Client = client, Reason = reason, AfterTheFact = afterTheFact,
            });

        public void Dispose() => Db.Dispose();
    }

    private sealed class FakeDirectory(IList<NotificationPerson> people) : INotificationPeopleDirectory
    {
        public Task<IList<NotificationPerson>> GetPeopleAsync() => Task.FromResult(people);
    }

    private sealed class FakeGuardRules : IGuardRuleProvider
    {
        public Task<IList<GuardRule>> GetRulesAsync() => Task.FromResult<IList<GuardRule>>(
        [
            new GuardRule { Id = "VC-GUARD-002", Protect = GuardProtect.Access },
            new GuardRule { Id = "VC-GUARD-099", Protect = GuardProtect.Notify },
        ]);
    }

    private sealed class FakeHost(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "platform";
        public string ContentRootPath { get; set; } = ".";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; }
    }

    private sealed class FixedClock(DateTime now) : ISecurityPostureClock
    {
        public DateTime UtcNow => now;
    }

    private sealed class FakeMailer : ISecurityMailer
    {
        public bool Available { get; set; } = true;
        public List<(SecurityMail Mail, List<string> To)> Sent { get; } = [];
        public bool IsAvailable => Available;

        public Task<int> SendAsync(SecurityMail mail, IList<NotificationRecipient> recipients)
        {
            Sent.Add((mail, recipients.Select(r => r.Email).ToList()));
            return Task.FromResult(recipients.Count);
        }
    }

    /// <summary>The module's settings in memory, with their registered defaults.</summary>
    private sealed class FakeSettings : ISettingsManager
    {
        private readonly Dictionary<string, object> _values = new(StringComparer.OrdinalIgnoreCase);

        public object this[string name]
        {
            get => _values[name];
            set => _values[name] = value;
        }

        public Task<ObjectSettingEntry> GetObjectSettingAsync(string name, string objectType = null, string objectId = null)
        {
            var descriptor = ModuleConstants.Settings.AllSettings.First(s => s.Name == name);
            return Task.FromResult(new ObjectSettingEntry(descriptor)
            {
                Value = _values.TryGetValue(name, out var v) ? v : descriptor.DefaultValue,
            });
        }

        public async Task<IEnumerable<ObjectSettingEntry>> GetObjectSettingsAsync(IEnumerable<string> names, string objectType = null, string objectId = null)
        {
            var result = new List<ObjectSettingEntry>();
            foreach (var name in names) result.Add(await GetObjectSettingAsync(name, objectType, objectId));
            return result;
        }

        public Task SaveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public Task RemoveObjectSettingsAsync(IEnumerable<ObjectSettingEntry> objectSettings) => Task.CompletedTask;
        public IEnumerable<SettingDescriptor> AllRegisteredSettings => ModuleConstants.Settings.AllSettings;
        public void RegisterSettings(IEnumerable<SettingDescriptor> settings, string moduleId = null) { }
        public void RegisterSettingsForType(IEnumerable<SettingDescriptor> settings, string typeName) { }
        public IEnumerable<SettingDescriptor> GetSettingsForType(string typeName) => [];
        public IDictionary<string, string[]> GetSettingTypeAssignments() => new Dictionary<string, string[]>();
    }
}

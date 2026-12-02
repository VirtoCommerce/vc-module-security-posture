using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using VirtoCommerce.MCP.Core;
using VirtoCommerce.MCP.Core.Attributes;
using VirtoCommerce.MCP.Core.Services;
using VirtoCommerce.Platform.Core;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.Platform.Core.Security.SignInLog;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.MCP;

public sealed class McpAssemblyMarker
{
}

/// <summary>Security Posture for the security officer's agent. Reading is free; every change waits for another person.</summary>
[McpServerToolType]
[McpScope(McpScopes.Admin)]
public class SecurityPostureTools( // NOSONAR S107: primary constructor of an MCP tool type, every parameter is a DI service
    IPostureSummaryService summaryService,
    IFindingService findingService,
    IAssessmentService assessmentService,
    IControlRegistry controlRegistry,
    IChangeRequestService changeService,
    IRiskAcceptanceService riskService,
    IRuleSourceService sourceService,
    IEvidenceService evidenceService,
    IUserSearchService userSearchService,
    IUxMetricsService uxMetrics,
    IHttpContextAccessor httpContextAccessor)
{
    private const int FindingHistoryLength = 15;
    private const int SignInTopUsers = 10;
    private const int MaxSignInDays = 30;
    private const int MaxFailedSignIns = 500;
    private const int OwnerSearchTake = 5;
    private const int RiskAcceptanceEndHour = 23;
    private const int DefaultEvidencePeriodDays = 90;
    private const int GuardPendingRows = 20;

    // the OAuth client of the agent: the client_id claim, then the authorized party, then the presenter
    private static readonly string[] _clientClaimTypes = ["client_id", "azp", "oi_prst"];

    private string UserName => httpContextAccessor.HttpContext?.User?.Identity?.Name ?? "agent";

    private string Client
    {
        get
        {
            var client = GetClientId(httpContextAccessor.HttpContext?.User);
            return string.IsNullOrEmpty(client) ? "MCP" : $"MCP ({client})";
        }
    }

    private static string GetClientId(ClaimsPrincipal user)
    {
        if (user is null)
        {
            return null;
        }

        return _clientClaimTypes.Select(type => user.FindFirst(type)?.Value).FirstOrDefault(value => value is not null);
    }

    private async Task CountAsync(string tool)
    {
        try
        {
            await uxMetrics.RecordAsync([new UxEvent { SessionId = "mcp", UserName = UserName, Channel = "mcp", Type = "tool-call", Target = tool, CreatedDate = DateTime.UtcNow }]);
        }
        catch
        {
            // metrics never break a tool call
        }
    }

    [McpServerTool(Name = "get_posture_summary", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("The installation's security posture now: score out of 100 with the weekly change and target, open findings by severity, regressions, " +
        "findings past their due date, score by category, the top actions with the points each adds, and what waits for approval. Start here.")]
    public async Task<object> GetPostureSummary()
    {
        await CountAsync("get_posture_summary");
        var s = await summaryService.GetSummaryAsync();
        return new
        {
            score = s.Score,
            change_this_week = s.ScoreDelta,
            target = s.Target,
            environment = s.Environment,
            emulator_scenario = string.IsNullOrEmpty(s.ScenarioId) ? null : s.ScenarioId,
            last_assessment = s.LastAssessment is null ? null : new { s.LastAssessment.Id, at = s.LastAssessment.CompletedDate, trigger = s.LastAssessment.Trigger },
            open = s.OpenBySeverity,
            regressed = s.Regressed,
            past_due = s.PastDue,
            mean_hours_to_resolve = s.MeanHoursToResolve,
            controls_passing = $"{s.ControlsPassing} of {s.ControlsEvaluated}",
            categories = s.Categories.Select(c => new { c.Category, c.Score, c.Open, points_to_gain = c.PointsToGain }),
            top_actions = s.TopActions.Select(a => new { finding_id = a.FindingId, a.ControlId, a.Title, severity = a.Severity.ToString(), asset = a.AssetName, a.Points, regressed = a.Regressed, past_due = a.PastDue, owner = a.OwnerName, fix = a.RemediationKind.ToString() }),
            waiting = new { changes = s.PendingChanges, risk_acceptances = s.PendingRiskAcceptances, rule_updates = s.RuleUpdatesWaiting, exceptions_expiring_14_days = s.ExpiringExceptions },
        };
    }

    [McpServerTool(Name = "list_findings", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("Search findings, most urgent first. Returns compact rows; call get_finding for evidence and history.")]
    public async Task<object> ListFindings( // NOSONAR S107: each parameter is an argument of the published MCP tool schema
        IMcpPageSizeResolver pageSizeResolver,
        [Description("IdentityAccess, SessionsTokens, ApiIntegrations, AiAgents, DataProtection, ApplicationHardening, ModulesSupplyChain, MonitoringAudit or Hosting.")] string category = null,
        [Description("Critical, High, Medium or Low.")] string severity = null,
        [Description("Open (default: every open state), Regressed, RiskAccepted, Resolved, FalsePositive or All.")] string state = null,
        [Description("Only findings past their due date.")] bool past_due = false,
        [Description("Text in the title, control id or asset.")] string keyword = null,
        [Description("Rows to skip.")] int? skip = null,
        [Description("Rows to return. Omit it for the default page size.")] int? take = null,
        [Description("Only the findings of this control, such as VC-MFA-001 (from explain_control or get_compliance_coverage).")] string control_id = null)
    {
        await CountAsync("list_findings");
        var criteria = new FindingSearchCriteria
        {
            Keyword = keyword,
            ControlId = string.IsNullOrWhiteSpace(control_id) ? null : control_id.Trim(),
            Skip = Math.Max(skip ?? 0, 0),
            Take = await pageSizeResolver.GetPageSizeAsync(take),
            PastDue = past_due ? true : null,
        };
        if (!string.IsNullOrEmpty(category))
        {
            criteria.Categories = [category];
        }

        if (Enum.TryParse<Severity>(severity, true, out var sev))
        {
            criteria.Severities = [sev];
        }

        ApplyStateFilter(criteria, state);
        var result = await findingService.SearchAsync(criteria);
        return new
        {
            items = result.Results.Select(f => new
            {
                finding_id = f.Id, control_id = f.ControlId, f.Title, severity = f.Severity.ToString(), state = f.State.ToString(), f.Category,
                asset = f.AssetName, owner = f.OwnerName, due = f.DueDate, past_due = f.IsPastDue, fix = f.RemediationKind.ToString(), external = f.ExternalKey,
            }),
            total_count = result.TotalCount,
            skip = criteria.Skip,
            take = criteria.Take,
            has_more = criteria.Skip + criteria.Take < result.TotalCount,
        };
    }

    private static void ApplyStateFilter(FindingSearchCriteria criteria, string state)
    {
        if (string.IsNullOrEmpty(state) || state.Equals("Open", StringComparison.OrdinalIgnoreCase))
        {
            criteria.OnlyOpen = true;
            return;
        }

        if (state.Equals("All", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!Enum.TryParse<FindingState>(state, true, out var parsed))
        {
            throw new McpException($"Unknown state '{state}'. Use Open, Regressed, RiskAccepted, Resolved, FalsePositive or All.");
        }

        criteria.States = [parsed];
    }

    [McpServerTool(Name = "get_finding", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("A finding with why it matters, the evidence the check saw, its history (who changed what and when), the fix and what it changes, " +
        "related advisories, change requests and accepted risks.")]
    public async Task<object> GetFinding([Description("Finding id from list_findings or get_posture_summary.")] string finding_id)
    {
        await CountAsync("get_finding");
        var d = await findingService.GetDetailsAsync(finding_id) ?? throw new McpException($"Finding '{finding_id}' was not found.");
        return new
        {
            finding_id = d.Finding.Id, control_id = d.Finding.ControlId, d.Finding.Title, severity = d.Finding.Severity.ToString(), state = d.Finding.State.ToString(),
            asset = d.Finding.AssetName, detail = d.Finding.Detail, first_seen = d.Finding.FirstSeenDate, last_seen = d.Finding.LastSeenDate, due = d.Finding.DueDate,
            owner = d.Finding.OwnerName, regressions = d.Finding.RegressionCount, points = d.Points,
            why = d.Control?.Description, frameworks = d.Finding.Frameworks.Select(f => $"{f.Framework} {f.Ref}"),
            evidence = d.Finding.Evidence,
            fix = d.Control is null ? null : new { kind = d.Control.Remediation.Kind, guidance = d.Control.Remediation.Guidance, risk = d.Control.Remediation.Risk, can_request_automatic_fix = d.CanAutoFix },
            history = d.Events.Take(FindingHistoryLength).Select(e => new { at = e.CreatedDate, e.Type, by = e.Actor, via = e.Client, e.Comment }),
            changes = d.Changes.Select(c => new { c.Number, state = c.State.ToString(), change = $"{c.TargetName}: {c.BeforeValue} -> {c.AfterValue}", requested_by = c.RequestedBy, approved_by = c.ApprovedBy }),
            risk_acceptances = d.RiskAcceptances.Select(r => new { state = r.State.ToString(), until = r.ExpiresDate, r.Reason }),
            advisories = d.Advisories.Select(a => new { a.Id, a.Summary, fixed_in = a.Fixed, exploited = a.Exploited, a.Url }),
            external = d.Finding.ExternalKey, external_url = d.Finding.ExternalUrl,
        };
    }

    [McpServerTool(Name = "explain_control", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("What a control checks, why, how to fix it and which framework requirements it maps to.")]
    public async Task<object> ExplainControl([Description("Control id, for example VC-MFA-001.")] string control_id)
    {
        await CountAsync("explain_control");
        var c = await controlRegistry.GetControlAsync(control_id) ?? throw new McpException($"Control '{control_id}' is not active.");
        return new
        {
            c.Id, c.Title, c.Description, c.Category, c.Severity, applies_to = c.AppliesTo.Asset, environments = c.AppliesTo.Environments,
            check = c.Check.Cel ?? "Matches installed packages against security advisories.",
            fix = new { c.Remediation.Kind, c.Remediation.Guidance, c.Remediation.Risk },
            frameworks = c.Frameworks.Select(f => $"{f.Framework} {f.Ref}"), pack = $"{c.PackId} {c.PackVersion}",
        };
    }

    [McpServerTool(Name = "compare_assessments", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("What started failing and what got fixed between the last two assessments (or two given ones). Use it to investigate a regression.")]
    public async Task<object> CompareAssessments(
        [Description("Older assessment id. Omit for the one before the latest.")] string from_id = null,
        [Description("Newer assessment id. Omit for the latest.")] string to_id = null)
    {
        await CountAsync("compare_assessments");
        var c = await assessmentService.CompareAsync(from_id, to_id) ?? throw new McpException("There is no completed assessment yet; call run_assessment.");
        return new
        {
            from = c.From is null ? null : new { c.From.Id, at = c.From.CompletedDate, c.From.Trigger, c.From.Score },
            to = new { c.To.Id, at = c.To.CompletedDate, c.To.Trigger, c.To.Score },
            score_change = c.ScoreChange,
            started_failing = c.NewlyFailing.Select(r => new { r.ControlId, asset = r.AssetName, evidence = r.Evidence }),
            fixed_since = c.NewlyPassing.Select(r => new { r.ControlId, asset = r.AssetName }),
        };
    }

    [McpServerTool(Name = "get_compliance_coverage", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("Coverage of compliance frameworks (PCI DSS 4.0.1, OWASP ASVS, ...): requirements passing, failing and accepted. Mappings are not verified by an assessor; say so.")]
    public async Task<object> GetComplianceCoverage([Description("Framework id, for example pci-dss-4.0.1. Omit for all.")] string framework = null)
    {
        await CountAsync("get_compliance_coverage");
        var all = await summaryService.GetCoverageAsync();
        return all.Where(f => framework is null || string.Equals(f.Framework, framework, StringComparison.OrdinalIgnoreCase)).Select(f => new
        {
            framework = f.Framework, f.Title, f.Requirements, f.Passing, f.Failing, f.Accepted, mapping_verified = f.Verified,
            failing_requirements = f.Items.Where(i => i.Status == "Failing").Select(i => new { i.Ref, controls = i.ControlIds }),
        });
    }

    [McpServerTool(Name = "investigate_signins", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(PlatformConstants.Security.Permissions.SecuritySignInLogRead)]
    [Description("Failed and successful sign-ins of the last days, grouped by user and reason. Use it to check brute force or a suspicious account.")]
    public async Task<object> InvestigateSignins(
        IUserSignInLogSearchService signInLog,
        [Description("How many days back, 1 to 30.")] int days = 7)
    {
        await CountAsync("investigate_signins");
        var since = DateTime.UtcNow.AddDays(-Math.Clamp(days, 1, MaxSignInDays));
        var failed = await signInLog.SearchAsync(new UserSignInLogSearchCriteria { Succeeded = false, StartDate = since, Take = MaxFailedSignIns });
        var recent = failed.Results;
        return new
        {
            days,
            failed_total = recent.Count,
            by_user = recent.GroupBy(r => r.UserName ?? "(unknown)").OrderByDescending(g => g.Count()).Take(SignInTopUsers)
                .Select(g => new { user = g.Key, failed = g.Count(), reasons = g.GroupBy(r => r.FailureReason).Select(r => $"{r.Key}: {r.Count()}"), last = g.Max(r => r.CreatedDate) }),
        };
    }

    [McpServerTool(Name = "list_rule_updates", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("Rule pack updates waiting for review, with what changes: rules added, changed and removed, findings that would open or close, score before and after.")]
    public async Task<object> ListRuleUpdates()
    {
        await CountAsync("list_rule_updates");
        var versions = await sourceService.GetPackVersionsAsync();
        return versions.Where(v => v.State == RulePackState.Staged).Select(v => new
        {
            version_id = v.Id, pack = v.PackId, v.Version, source = v.SourceName,
            added = v.Diff?.Added, changed = v.Diff?.Changed, removed = v.Diff?.Removed,
            findings_to_open = v.Diff?.FindingsToOpen, findings_to_close = v.Diff?.FindingsToClose,
            score = v.Diff is null ? null : $"{v.Diff.ScoreBefore} -> {v.Diff.ScoreAfter}",
        });
    }

    [McpServerTool(Name = "run_assessment", ReadOnly = false, Destructive = false, Idempotent = false)]
    [Authorize(Permissions.Assess)]
    [McpRequiresConfirmation("Run a security assessment of the installation now?")]
    [Description("Assess the installation now instead of waiting for the schedule. Returns the new score and what opened, resolved or regressed.")]
    public async Task<object> RunAssessment()
    {
        await CountAsync("run_assessment");
        var a = await assessmentService.RunAsync(AssessmentTriggers.Agent, null, UserName);
        return new { assessment_id = a.Id, state = a.State.ToString(), a.Score, passed = a.Passed, failed = a.Failed, opened = a.OpenedFindings, resolved = a.ResolvedFindings, regressed = a.RegressedFindings, error = a.Error };
    }

    [McpServerTool(Name = "assign_finding", ReadOnly = false, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Remediate)]
    [McpRequiresConfirmation("Assign this security finding?")]
    [Description("Give a finding an owner and, optionally, a due date. The owner is a Backoffice user name; 'me' means the signed-in user.")]
    public async Task<object> AssignFinding(
        [Description("Finding id.")] string finding_id,
        [Description("User name of the owner, or 'me'.")] string owner,
        [Description("Due date, yyyy-MM-dd. Omit to keep the SLA date.")] string due = null,
        [Description("Note for the history.")] string note = null)
    {
        await CountAsync("assign_finding");
        var userName = owner?.Equals("me", StringComparison.OrdinalIgnoreCase) == true ? UserName : owner;
        var users = await userSearchService.SearchUsersAsync(new UserSearchCriteria { Keyword = userName, Take = OwnerSearchTake });
        var user = users.Results.FirstOrDefault(u => string.Equals(u.UserName, userName, StringComparison.OrdinalIgnoreCase))
            ?? throw new McpException($"No Backoffice user '{userName}'. Give an exact user name.");
        DateTime? dueDate = null;
        if (!string.IsNullOrEmpty(due))
        {
            if (!DateTime.TryParse(due, out var parsed))
            {
                throw new McpException("Give the due date as yyyy-MM-dd.");
            }

            dueDate = DateTime.SpecifyKind(parsed.Date, DateTimeKind.Utc);
        }
        try
        {
            var f = await findingService.AssignAsync(finding_id, new AssignRequest { OwnerId = user.Id, OwnerName = user.UserName, DueDate = dueDate, Comment = note }, UserName, ActorType.Agent, Client);
            return new { finding_id = f.Id, owner = f.OwnerName, due = f.DueDate, state = f.State.ToString() };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "propose_remediation", ReadOnly = false, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Remediate)]
    [McpRequiresConfirmation("Request this security fix? Another person approves it before it is applied.")]
    [Description("Request the automatic fix of a finding. Nothing changes now: a change request with the before and after values waits for another person " +
        "with the approve permission in Security › Changes. Tell the user its number. With preview_only, only shows what would change. " +
        "Only for an open, in-progress or regressed finding; imported findings have no automatic fix.")]
    public async Task<object> ProposeRemediation(
        [Description("Finding id.")] string finding_id,
        [Description("Why, for the approver.")] string reason = null,
        [Description("Only show what the fix would change; request nothing.")] bool preview_only = false)
    {
        await CountAsync("propose_remediation");
        try
        {
            var change = preview_only
                ? await changeService.PreviewAsync(finding_id)
                : await changeService.ProposeAsync(new ChangeProposal { FindingId = finding_id, Reason = reason }, UserName, Client);
            return new
            {
                number = change.Number, state = preview_only ? "preview" : change.State.ToString(), change = change.TargetName,
                from = change.BeforeValue, to = change.AfterValue, blast_radius = change.BlastRadius, risk = change.Risk, points = change.ScoreGain,
                next = preview_only ? "Call again without preview_only to request it." : "Another person approves it in Security › Changes; it is then applied and verified.",
            };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "request_risk_acceptance", ReadOnly = false, Destructive = false, Idempotent = false)]
    [Authorize(Permissions.AcceptRisk)]
    [McpRequiresConfirmation("Ask to accept this security risk? Another person approves it.")]
    [Description("Ask to accept a finding's risk until a date (at most 90 days) with a reason and a compensating control. Another person approves it; " +
        "when it expires the finding opens again.")]
    public async Task<object> RequestRiskAcceptance(
        [Description("Finding id.")] string finding_id,
        [Description("Why the risk is acceptable for now.")] string reason,
        [Description("End date, yyyy-MM-dd, at most 90 days ahead.")] string until,
        [Description("What reduces the risk meanwhile.")] string compensating_control = null)
    {
        await CountAsync("request_risk_acceptance");
        if (!DateTime.TryParse(until, out var date))
        {
            throw new McpException("Give the end date as yyyy-MM-dd.");
        }

        try
        {
            var r = await riskService.RequestAsync(new RiskAcceptanceRequest { FindingId = finding_id, Reason = reason, CompensatingControl = compensating_control, ExpiresDate = DateTime.SpecifyKind(date.Date.AddHours(RiskAcceptanceEndHour), DateTimeKind.Utc) }, UserName);
            return new { state = r.State.ToString(), until = r.ExpiresDate, next = "Another person approves it in Security › Exceptions." };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "draft_custom_rule", ReadOnly = false, Destructive = false, Idempotent = false)]
    [Authorize(Permissions.Manage)]
    [McpRequiresConfirmation("Save this custom rule as a draft? It stays inactive until another person activates it.")]
    [Description("Write a custom rule as a CEL expression over the installation's facts and test it; with save, stage it as a new version of the custom rules pack " +
        "that another person activates. Facts: installation, configuration, identity, sessions, settings.global, modules, packages, apiKeys, oauthApps, oauth, endpoints, data, stores, mcp.")]
    public async Task<object> DraftCustomRule( // NOSONAR S107: three injected services plus the arguments of the published MCP tool schema
        IRuleEvaluator evaluator,
        IFactCollector factCollector,
        IEmulatorService emulator,
        [Description("Rule id starting with CUSTOM-.")] string rule_id,
        [Description("Short title stated as the good state, for example 'No more than 3 administrators'.")] string title,
        [Description("CEL expression that is true when the installation is fine.")] string cel,
        [Description("critical, high, medium or low.")] string severity = "medium",
        [Description("Category, as in list_findings.")] string category = "ApplicationHardening",
        [Description("How to fix it, for the owner.")] string guidance = null,
        [Description("Stage the rule for activation; otherwise only test it.")] bool save = false)
    {
        await CountAsync("draft_custom_rule");
        var facts = await factCollector.CollectAsync(await emulator.GetActiveScenarioIdAsync(), default);
        var (valid, error, result) = evaluator.Test(cel, facts, null);
        if (!valid)
        {
            throw new McpException($"The expression doesn't work: {error}");
        }

        if (!save)
        {
            return new { valid, passes_now = result, next = "Call again with save true to stage it." };
        }

        try
        {
            var version = await sourceService.SaveCustomRuleAsync(new Control
            {
                Id = rule_id, Title = title, Category = category, Severity = severity,
                Check = new ControlCheck { Cel = cel }, Remediation = new ControlRemediation { Kind = "guided", Guidance = guidance },
            }, UserName);
            return new { valid, passes_now = result, staged = $"{version.PackId} {version.Version}", version_id = version.Id, next = "Another person activates it in Security › Rules." };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "activate_rule_pack", ReadOnly = false, Destructive = true, Idempotent = true)]
    [Authorize(Permissions.Manage)]
    [McpRequiresApproval]
    [Description("Activate a staged rule pack version. The change is submitted for approval; tell the user the change id and that another person must approve it.")]
    public async Task<object> ActivateRulePack(
        [Description("version_id from list_rule_updates.")] string version_id,
        bool dryRun = false)
    {
        await CountAsync("activate_rule_pack");
        var version = await sourceService.GetPackVersionAsync(version_id) ?? throw new McpException($"Pack version '{version_id}' was not found.");
        if (version.State != RulePackState.Staged)
        {
            throw new McpException($"{version.PackId} {version.Version} is {version.State}; only a staged version can be activated.");
        }

        var preview = new
        {
            action = "activate_rule_pack", object_type = "rule_pack", object_id = version.Id, object_name = $"{version.PackId} {version.Version}", dry_run = dryRun,
            changes = new[]
            {
                new { field = "active_version", from = version.Diff?.PreviousVersion, to = version.Version },
                new { field = "score", from = version.Diff?.ScoreBefore.ToString(), to = version.Diff?.ScoreAfter.ToString() },
            },
            warnings = version.Diff is { FindingsToOpen: > 0 } ? new[] { $"{version.Diff.FindingsToOpen} findings will open." } : Array.Empty<string>(),
        };
        if (dryRun)
        {
            return preview;
        }

        try
        {
            await sourceService.ActivateAsync(version_id, UserName);
            await assessmentService.RunAsync(AssessmentTriggers.RulePack, $"pack:{version_id}", UserName);
            return preview with { dry_run = false };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "export_evidence_pack", ReadOnly = false, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Evidence)]
    [McpRequiresConfirmation("Create a security evidence pack?")]
    [Description("Create an evidence pack for an auditor for a framework and period (default: the last 90 days). Returns its id and hash; the officer downloads it " +
        "as JSON, OSCAL or SARIF in Security › Compliance.")]
    public async Task<object> ExportEvidencePack(
        [Description("Framework id, for example pci-dss-4.0.1.")] string framework = "pci-dss-4.0.1",
        [Description("Period start, yyyy-MM-dd.")] string from = null,
        [Description("Period end, yyyy-MM-dd.")] string to = null)
    {
        await CountAsync("export_evidence_pack");
        var end = DateTime.TryParse(to, out var t) ? DateTime.SpecifyKind(t, DateTimeKind.Utc) : DateTime.UtcNow;
        var start = DateTime.TryParse(from, out var f) ? DateTime.SpecifyKind(f, DateTimeKind.Utc) : end.AddDays(-DefaultEvidencePeriodDays);
        try
        {
            var pack = await evidenceService.CreateAsync(framework, start, end, UserName);
            return new { evidence_id = pack.Id, pack.Framework, period = $"{pack.PeriodFrom:yyyy-MM-dd} – {pack.PeriodTo:yyyy-MM-dd}", sha256 = pack.Sha256, controls = pack.ControlCount, findings = pack.Findings, exceptions = pack.Exceptions, mapping_verified = false };
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    [McpServerTool(Name = "guard_status", ReadOnly = true, Destructive = false, Idempotent = true)]
    [Authorize(Permissions.Read)]
    [Description("Security Guard now: the guard level (0 Observe, 1 Guarded, 2 Strict, 3 Lockdown), when a lockdown ends, the break-glass accounts " +
        "and trusted integrations, the requests waiting for a second person, and what the guard recorded, stopped for approval or blocked in the last 7 days.")]
    public async Task<object> GetGuardStatus(IGuardService guardService)
    {
        await CountAsync("guard_status");
        var status = await guardService.GetStatusAsync();
        var pending = await guardService.SearchRequestsAsync(new GuardRequestSearchCriteria { States = [GuardRequestState.Pending], Take = GuardPendingRows });
        return new
        {
            level = (int)status.Level,
            level_name = status.Level.ToString(),
            lockdown_until = status.LockdownUntil,
            break_glass_accounts = status.BreakGlassUsers,
            trusted_clients = status.TrustedClients,
            permit_minutes = status.PermitMinutes,
            active_rules = status.Rules.Count,
            pending_requests = status.PendingRequests,
            pending = pending.Results.Select(r => new
            {
                r.Id, r.Number, r.Kind, r.Operation, rule = r.RuleId, r.Summary, requested_by = r.RequestedBy, requested = r.CreatedDate, expires = r.ExpiresDate,
            }),
            pending_level_change = status.PendingLevelRequest is null ? null : new
            {
                status.PendingLevelRequest.Number, requested_by = status.PendingLevelRequest.RequestedBy, to_level = status.PendingLevelRequest.Level?.ToString(),
            },
            last_7_days = status.LastWeek,
        };
    }
}

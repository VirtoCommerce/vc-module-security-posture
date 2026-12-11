using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Search;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Services;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.Web.Controllers.Api;

[Authorize]
[Route("api/security-posture")]
public class SecurityPostureController(
    IPostureSummaryService summaryService,
    IAssessmentService assessmentService,
    IFindingService findingService,
    IChangeRequestService changeService,
    IRiskAcceptanceService riskService,
    IRuleSourceService sourceService,
    IControlRegistry controlRegistry,
    IRuleEvaluator evaluator,
    IFactCollector factCollector,
    IEvidenceService evidenceService,
    IProfileService profileService,
    IEmulatorService emulator,
    IUxMetricsService uxMetrics,
    IUserSearchService userSearchService,
    IApproverGrantService grantService,
    ISetupStatusService setupService,
    IAuthorizationService authorizationService,
    ISecurityPostureClock clock) : Controller
{
    private const int MaxAssessmentTake = 100;
    private const int MaxSearchTake = 200;
    private const int DefaultEvidencePeriodDays = 90;

    private string UserName => User.Identity?.Name ?? "unknown";

    private BadRequestObjectResult Problem(InvalidOperationException ex) => BadRequest(new { message = ex.Message });

    private async Task<bool> HasApprovePermissionAsync() => (await authorizationService.AuthorizeAsync(User, Permissions.Approve)).Succeeded;

    /// <summary>
    /// Approvals need security-posture:approve, or a temporary approver grant that covers the item. Null when the user may decide;
    /// a 403 otherwise.
    /// </summary>
    private async Task<ActionResult> DenyUnlessApproverAsync(Func<ApproverGrant, Task<bool>> covers)
    {
        if (await HasApprovePermissionAsync())
        {
            return null;
        }
        var grant = await grantService.GetActiveForUserAsync(User.GetUserId());
        return grant is not null && await covers(grant) ? null : Forbid();
    }

    private Task<ActionResult> DenyUnlessChangeApproverAsync(string id) =>
        DenyUnlessApproverAsync(async g => ApproverGrantScope.CoversChange(g, await changeService.GetAsync(id)));

    private Task<ActionResult> DenyUnlessRiskApproverAsync(string id) =>
        DenyUnlessApproverAsync(async g => ApproverGrantScope.CoversRisk(g, await riskService.GetAsync(id), clock.UtcNow));

    private static TResult ToSearchResult<TResult, T>(GenericSearchResult<T> source)
        where TResult : GenericSearchResult<T>, new()
    {
        return new TResult { TotalCount = source.TotalCount, Results = source.Results };
    }

    // ---------- Overview ----------

    [HttpGet("summary")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<PostureSummary>> GetSummary() => Ok(await summaryService.GetSummaryAsync());

    [HttpGet("coverage")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<FrameworkCoverage>>> GetCoverage() => Ok(await summaryService.GetCoverageAsync());

    // ---------- Assessments ----------

    [HttpPost("assessments")]
    [Authorize(Permissions.Assess)]
    public async Task<ActionResult<Assessment>> RunAssessment()
    {
        var assessment = await assessmentService.RunAsync(AssessmentTriggers.Manual, null, UserName);
        assessment.Results = [];
        return Ok(assessment);
    }

    [HttpGet("assessments")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<AssessmentSearchResult>> SearchAssessments([FromQuery] int skip = 0, [FromQuery] int take = 20)
    {
        var criteria = new AssessmentSearchCriteria { Skip = skip, Take = Math.Clamp(take, 1, MaxAssessmentTake) };
        return Ok(ToSearchResult<AssessmentSearchResult, Assessment>(await assessmentService.SearchAsync(criteria)));
    }

    [HttpGet("assessments/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<Assessment>> GetAssessment(string id)
    {
        var result = await assessmentService.GetAsync(id, true);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpGet("assessments/compare")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<AssessmentComparison>> Compare([FromQuery] string from = null, [FromQuery] string to = null)
    {
        var result = await assessmentService.CompareAsync(from, to);
        if (result is null)
        {
            return NotFound();
        }

        result.From?.Results.Clear();
        result.To?.Results.Clear();
        return Ok(result);
    }

    // ---------- Findings ----------

    [HttpPost("findings/search")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<FindingSearchResult>> SearchFindings([FromBody] FindingSearchCriteria criteria)
    {
        criteria ??= new FindingSearchCriteria();
        criteria.Take = Math.Clamp(criteria.Take, 0, MaxSearchTake);
        return Ok(ToSearchResult<FindingSearchResult, Finding>(await findingService.SearchAsync(criteria)));
    }

    [HttpGet("findings/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<FindingDetails>> GetFinding(string id)
    {
        var result = await findingService.GetDetailsAsync(id);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpPost("findings/{id}/assign")]
    [Authorize(Permissions.Remediate)]
    public async Task<ActionResult<Finding>> Assign(string id, [FromBody] AssignRequest request)
    {
        try { return Ok(await findingService.AssignAsync(id, request, UserName, ActorType.User, "Backoffice")); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    // an approver's decision, not the requester's; it holds for 180 days, then a check that still fails reopens the finding
    [HttpPost("findings/{id}/false-positive")]
    [Authorize(Permissions.Approve)]
    public async Task<ActionResult<Finding>> MarkFalsePositive(string id, [FromBody] DecisionRequest request)
    {
        try { return Ok(await findingService.MarkFalsePositiveAsync(id, request?.Comment, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("findings/{id}/reopen")]
    [Authorize(Permissions.Remediate)]
    public async Task<ActionResult<Finding>> Reopen(string id, [FromBody] DecisionRequest request)
    {
        try { return Ok(await findingService.ReopenAsync(id, request?.Comment, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("findings/import")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<int>> Import([FromBody] IList<Finding> findings) => Ok(await findingService.ImportAsync(findings ?? [], UserName));

    [HttpGet("findings/{id}/fix-preview")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ChangeRequest>> PreviewFix(string id)
    {
        try { return Ok(await changeService.PreviewAsync(id)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    // ---------- Changes ----------

    [HttpPost("changes")]
    [Authorize(Permissions.Remediate)]
    public async Task<ActionResult<ChangeRequest>> ProposeChange([FromBody] ChangeProposal proposal)
    {
        if (string.IsNullOrEmpty(proposal?.FindingId))
        {
            return BadRequest(new { message = "Give the finding id." });
        }

        try { return Ok(await changeService.ProposeAsync(proposal, UserName, "Backoffice")); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("changes/search")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ChangeRequestSearchResult>> SearchChanges([FromBody] ChangeRequestSearchCriteria criteria)
    {
        criteria ??= new ChangeRequestSearchCriteria();
        criteria.Skip = Math.Max(criteria.Skip, 0);
        criteria.Take = Math.Clamp(criteria.Take, 0, MaxSearchTake);
        return Ok(ToSearchResult<ChangeRequestSearchResult, ChangeRequest>(await changeService.SearchAsync(criteria)));
    }

    [HttpGet("changes/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ChangeRequest>> GetChange(string id)
    {
        var result = await changeService.GetAsync(id);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpPost("changes/{id}/approve")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ChangeRequest>> ApproveChange(string id, [FromBody] DecisionRequest request)
    {
        if (await DenyUnlessChangeApproverAsync(id) is { } denied)
        {
            return denied;
        }
        try { return Ok(await changeService.ApproveAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("changes/{id}/reject")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ChangeRequest>> RejectChange(string id, [FromBody] DecisionRequest request)
    {
        if (await DenyUnlessChangeApproverAsync(id) is { } denied)
        {
            return denied;
        }
        try { return Ok(await changeService.RejectAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("changes/{id}/rollback")]
    [Authorize(Permissions.Approve)]
    public async Task<ActionResult<ChangeRequest>> RollbackChange(string id)
    {
        try { return Ok(await changeService.RollbackAsync(id, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    // ---------- Risk acceptances ----------

    [HttpPost("risk-acceptances")]
    [Authorize(Permissions.AcceptRisk)]
    public async Task<ActionResult<RiskAcceptance>> RequestRisk([FromBody] RiskAcceptanceRequest request)
    {
        try { return Ok(await riskService.RequestAsync(request, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("risk-acceptances/search")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<RiskAcceptanceSearchResult>> SearchRisks([FromBody] RiskAcceptanceSearchCriteria criteria)
    {
        criteria ??= new RiskAcceptanceSearchCriteria();
        criteria.Skip = Math.Max(criteria.Skip, 0);
        criteria.Take = Math.Clamp(criteria.Take, 0, MaxSearchTake);
        return Ok(ToSearchResult<RiskAcceptanceSearchResult, RiskAcceptance>(await riskService.SearchAsync(criteria)));
    }

    [HttpPost("risk-acceptances/{id}/approve")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<RiskAcceptance>> ApproveRisk(string id, [FromBody] DecisionRequest request)
    {
        if (await DenyUnlessRiskApproverAsync(id) is { } denied)
        {
            return denied;
        }
        try { return Ok(await riskService.ApproveAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("risk-acceptances/{id}/reject")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<RiskAcceptance>> RejectRisk(string id, [FromBody] DecisionRequest request)
    {
        if (await DenyUnlessRiskApproverAsync(id) is { } denied)
        {
            return denied;
        }
        try { return Ok(await riskService.RejectAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("risk-acceptances/{id}/revoke")]
    [Authorize(Permissions.AcceptRisk)]
    public async Task<ActionResult<RiskAcceptance>> RevokeRisk(string id)
    {
        try { return Ok(await riskService.RevokeAsync(id, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    // ---------- Setup and temporary approvers ----------

    /// <summary>What the home's setup stages read: who holds the roles, temporary approvers, the signed-in user's approval rights.</summary>
    [HttpGet("setup")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<SetupStatus>> GetSetup()
    {
        var grants = await grantService.GetActiveAsync();
        return Ok(new SetupStatus
        {
            Roles = await setupService.GetRoleCountsAsync(),
            ActiveGrants = grants.Count,
            CanApprove = await HasApprovePermissionAsync(),
            MyGrant = await grantService.GetActiveForUserAsync(User.GetUserId()),
        });
    }

    [HttpGet("approver-grants")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<ApproverGrantList>> GetApproverGrants() => Ok(new ApproverGrantList { Results = await grantService.GetActiveAsync() });

    /// <summary>Lets a backoffice user approve for 1 to 30 days (preview features only). Never oneself.</summary>
    [HttpPost("approver-grants")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<ApproverGrant>> GrantApprover([FromBody] ApproverGrantRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Choose the person and the days." });
        }
        try { return Ok(await grantService.GrantAsync(request, User.GetUserId(), UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("approver-grants/{id}/revoke")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<ApproverGrant>> RevokeApprover(string id)
    {
        try { return Ok(await grantService.RevokeAsync(id, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    // ---------- Rules ----------

    [HttpGet("controls")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<Control>>> GetControls() => Ok(await controlRegistry.GetActiveControlsAsync());

    [HttpGet("sources")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<RuleSource>>> GetSources() => Ok(await sourceService.GetSourcesAsync());

    [HttpPost("sources")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<RuleSource>> SaveSource([FromBody] RuleSource source)
    {
        try { return Ok(await sourceService.SaveSourceAsync(source, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpDelete("sources/{id}")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult> DeleteSource(string id)
    {
        try { await sourceService.DeleteSourceAsync(id); return NoContent(); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("sources/{id}/check")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<RuleSource>> CheckSource(string id)
    {
        try { return Ok(await sourceService.CheckAsync(id)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpGet("packs")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<RulePackVersion>>> GetPacks() => Ok(await sourceService.GetPackVersionsAsync());

    [HttpGet("packs/{id}")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<RulePackVersion>> GetPack(string id)
    {
        var result = await sourceService.GetPackVersionAsync(id);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpPost("packs/{id}/activate")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<RulePackVersion>> ActivatePack(string id)
    {
        try
        {
            var result = await sourceService.ActivateAsync(id, UserName);
            await assessmentService.RunAsync(AssessmentTriggers.RulePack, $"pack:{id}", UserName);
            return Ok(result);
        }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("packs/{id}/dismiss")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<RulePackVersion>> DismissPack(string id, [FromBody] DecisionRequest request)
    {
        try { return Ok(await sourceService.DismissAsync(id, UserName, request?.Comment)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("rules/custom")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<RulePackVersion>> SaveCustomRule([FromBody] Control control)
    {
        try { return Ok(await sourceService.SaveCustomRuleAsync(control, UserName)); }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("rules/test")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult> TestRule([FromBody] RuleTestRequest request)
    {
        if (string.IsNullOrWhiteSpace(request?.Cel))
        {
            return BadRequest(new { message = "Give a CEL expression to test." });
        }

        var facts = await factCollector.CollectAsync(await emulator.GetActiveScenarioIdAsync(), HttpContext.RequestAborted);
        var control = new Control { Id = "TEST", Check = new ControlCheck { Cel = request.Cel }, AppliesTo = new ControlScope { Asset = request.Asset ?? "installation" } };
        if (string.IsNullOrEmpty(request.Asset) || request.Asset == "installation")
        {
            var (valid, error, result) = evaluator.Test(request.Cel, facts, null);
            return Ok(new { valid, error, results = valid ? new[] { new { asset = "Installation", outcome = result?.ToString() } } : [] });
        }
        var results = evaluator.Evaluate(control, facts, null);
        var errors = results.Where(r => r.Outcome == CheckOutcome.Error).Select(r => r.Detail).FirstOrDefault();
        return Ok(new { valid = errors is null, error = errors, results = results.Select(r => new { asset = r.AssetName, outcome = r.Outcome.ToString() }) });
    }

    [HttpGet("facts")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult> GetFacts() =>
        Ok(await factCollector.CollectAsync(await emulator.GetActiveScenarioIdAsync(), HttpContext.RequestAborted));

    [HttpGet("advisories")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<Advisory>>> GetAdvisories() => Ok(await sourceService.GetAdvisoriesAsync());

    // ---------- Evidence ----------

    [HttpGet("evidence")]
    [Authorize(Permissions.Evidence)]
    public async Task<ActionResult<IList<EvidencePack>>> GetEvidence() => Ok(await evidenceService.GetPacksAsync());

    [HttpPost("evidence")]
    [Authorize(Permissions.Evidence)]
    public async Task<ActionResult<EvidencePack>> CreateEvidence([FromBody] EvidenceRequest request)
    {
        if (request is null)
        {
            return BadRequest(new { message = "Give the framework and the period." });
        }

        try
        {
            var to = request.To ?? DateTime.UtcNow;
            var from = request.From ?? to.AddDays(-DefaultEvidencePeriodDays);
            return Ok(await evidenceService.CreateAsync(request.Framework, from, to, UserName));
        }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpGet("evidence/{id}/export")]
    [Authorize(Permissions.Evidence)]
    public async Task<ActionResult> ExportEvidence(string id, [FromQuery] string format = "json")
    {
        var pack = await evidenceService.GetAsync(id);
        if (pack is null)
        {
            return NotFound();
        }

        var content = evidenceService.Export(pack, format);
        var extension = format?.ToLowerInvariant() switch { "oscal" => "oscal.json", "sarif" => "sarif", _ => "json" };
        return File(Encoding.UTF8.GetBytes(content), "application/json", $"evidence-{pack.Framework}-{pack.PeriodTo:yyyyMMdd}.{extension}");
    }

    // ---------- Profile ----------

    [HttpGet("profile")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<Profile>> GetProfile() => Ok(await profileService.GetDefaultAsync());

    [HttpPut("profile")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult<Profile>> SaveProfile([FromBody] Profile profile)
    {
        if (profile is null)
        {
            return BadRequest(new { message = "Give the profile." });
        }

        profile.IsDefault = true;
        return Ok(await profileService.SaveAsync(profile));
    }

    // ---------- People to assign ----------

    [HttpGet("owners")]
    [Authorize(Permissions.Remediate)]
    public async Task<ActionResult> GetOwners([FromQuery] string keyword = null)
    {
        var result = await userSearchService.SearchUsersAsync(new UserSearchCriteria { Keyword = keyword, Take = 20 });
        return Ok(result.Results.Where(u => u.IsAdministrator || u.UserType is "Administrator" or "Manager")
            .Select(u => new { id = u.Id, userName = u.UserName, email = u.Email }));
    }

    // ---------- Emulator ----------

    [HttpGet("emulator")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult> GetEmulator() => Ok(new
    {
        enabled = await emulator.IsEnabledAsync(),
        activeScenarioId = await emulator.GetActiveScenarioIdAsync(),
        scenarios = emulator.GetScenarios().Select(s => new { s.Id, s.Title, s.Description, s.Persona, s.Tasks, s.Steps }),
    });

    [HttpPost("emulator/scenarios/{id}/activate")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult> ActivateScenario(string id)
    {
        try
        {
            var assessment = await emulator.ActivateAsync(id, UserName);
            assessment.Results = [];
            return Ok(assessment);
        }
        catch (InvalidOperationException ex) { return Problem(ex); }
    }

    [HttpPost("emulator/deactivate")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult> DeactivateScenario()
    {
        await emulator.DeactivateAsync(UserName);
        return NoContent();
    }

    // ---------- UX metrics (emulator and demo) ----------

    [HttpPost("ux/events")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult> RecordUx([FromBody] IList<UxEvent> events)
    {
        events ??= [];
        foreach (var e in events)
        {
            e.UserName = UserName;
        }

        await uxMetrics.RecordAsync(events);
        return NoContent();
    }

    [HttpGet("ux/metrics")]
    [Authorize(Permissions.Read)]
    public async Task<ActionResult<IList<TaskMetric>>> GetUxMetrics() => Ok(await uxMetrics.GetTaskMetricsAsync());

    [HttpDelete("ux/events")]
    [Authorize(Permissions.Manage)]
    public async Task<ActionResult> ResetUx([FromQuery] string iteration = null)
    {
        await uxMetrics.ResetAsync(iteration);
        return NoContent();
    }
}

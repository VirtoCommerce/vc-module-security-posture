using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>Collects one area of facts about the installation, read only.</summary>
public interface IFactProvider
{
    string Area { get; }
    Task<object> CollectAsync(CancellationToken cancellationToken);
}

public interface IFactCollector
{
    /// <summary>Snapshot of every fact area, with the active emulator scenario applied when the emulator is on.</summary>
    Task<IDictionary<string, object>> CollectAsync(string scenarioId, CancellationToken cancellationToken);
    string Hash(IDictionary<string, object> facts);
}

public interface IControlRegistry
{
    Task<IList<Control>> GetActiveControlsAsync();
    Task<Control> GetControlAsync(string controlId);
    void Invalidate();
}

public interface IRuleEvaluator
{
    IList<CheckResult> Evaluate(Control control, IDictionary<string, object> facts, ProfileOverride profileOverride);
    /// <summary>Compiles and runs a CEL expression; used by the custom rule editor's test run.</summary>
    (bool Valid, string Error, object Result) Test(string cel, IDictionary<string, object> facts, object item);
}

public interface IAssessmentService
{
    Task<Assessment> RunAsync(string trigger, string triggerKey, string userName, CancellationToken cancellationToken = default);
    Task<Assessment> GetAsync(string id, bool withResults);
    Task<GenericSearchResult<Assessment>> SearchAsync(AssessmentSearchCriteria criteria);
    Task<AssessmentComparison> CompareAsync(string fromId, string toId);
}

public interface IFindingService
{
    Task<GenericSearchResult<Finding>> SearchAsync(FindingSearchCriteria criteria);
    Task<FindingDetails> GetDetailsAsync(string id);
    Task<Finding> AssignAsync(string id, AssignRequest request, string actor, ActorType actorType, string client = null);
    Task<Finding> MarkFalsePositiveAsync(string id, string comment, string actor);
    Task<Finding> ReopenAsync(string id, string comment, string actor);
    Task AddEventAsync(FindingEvent findingEvent);
    Task<int> ImportAsync(IList<Finding> findings, string actor);
}

public interface IPostureSummaryService
{
    Task<PostureSummary> GetSummaryAsync();
    Task<IList<FrameworkCoverage>> GetCoverageAsync();
    int GetPoints(Severity severity);
}

public interface IChangeRequestService
{
    Task<ChangeRequest> ProposeAsync(ChangeProposal proposal, string requester, string via);
    Task<ChangeRequest> PreviewAsync(string findingId);
    Task<ChangeRequest> ApproveAsync(string id, string approver, string comment);
    Task<ChangeRequest> RejectAsync(string id, string approver, string comment);
    Task<ChangeRequest> RollbackAsync(string id, string actor);
    Task<ChangeRequest> GetAsync(string id);
    Task<GenericSearchResult<ChangeRequest>> SearchAsync(ChangeRequestSearchCriteria criteria);
}

public interface IRiskAcceptanceService
{
    Task<RiskAcceptance> RequestAsync(RiskAcceptanceRequest request, string requester);
    Task<RiskAcceptance> ApproveAsync(string id, string approver, string comment);
    Task<RiskAcceptance> RejectAsync(string id, string approver, string comment);
    Task<RiskAcceptance> RevokeAsync(string id, string actor);
    Task<RiskAcceptance> GetAsync(string id);
    Task<GenericSearchResult<RiskAcceptance>> SearchAsync(RiskAcceptanceSearchCriteria criteria);
    Task<int> ExpireDueAsync();
}

public interface IRuleSourceService
{
    Task<IList<RuleSource>> GetSourcesAsync();
    Task<RuleSource> SaveSourceAsync(RuleSource source, string actor);
    Task DeleteSourceAsync(string id);
    /// <summary>Downloads, verifies and stages new pack versions, and refreshes advisories.</summary>
    Task<RuleSource> CheckAsync(string sourceId, CancellationToken cancellationToken = default);
    Task CheckAllAsync(CancellationToken cancellationToken = default);
    Task<IList<RulePackVersion>> GetPackVersionsAsync(bool includeContent = false);
    Task<RulePackVersion> GetPackVersionAsync(string id);
    Task<RulePackVersion> ActivateAsync(string versionId, string actor);
    Task<RulePackVersion> DismissAsync(string versionId, string actor, string reason);
    Task<RulePackVersion> SaveCustomRuleAsync(Control control, string actor);
    Task<IList<Advisory>> GetAdvisoriesAsync();
    Task EnsureBuiltinAsync();
}

public interface IEvidenceService
{
    Task<EvidencePack> CreateAsync(string framework, DateTime from, DateTime to, string actor);
    Task<IList<EvidencePack>> GetPacksAsync();
    Task<EvidencePack> GetAsync(string id);
    string Export(EvidencePack pack, string format);
}

public interface IProfileService
{
    Task<Profile> GetDefaultAsync();
    Task<Profile> SaveAsync(Profile profile);
}

public interface IEmulatorService
{
    IList<EmulatorScenario> GetScenarios();
    EmulatorScenario GetScenario(string id);
    /// <summary>The fact overlay to apply now: the scenario's baseline while it is being set up, then its facts.</summary>
    IDictionary<string, object> GetOverlay(string scenarioId);
    Task<bool> IsEnabledAsync();
    Task<string> GetActiveScenarioIdAsync();
    Task<Assessment> ActivateAsync(string scenarioId, string userName);
    Task<Assessment> DeactivateAsync(string userName);
    /// <summary>In a scenario, an approved fix changes nothing real; the emulator remembers it so the next check passes.</summary>
    void MarkFixed(string scenarioId, string controlId, string assetKey);
    void UnmarkFixed(string scenarioId, string controlId, string assetKey);
    bool IsFixed(string scenarioId, string controlId, string assetKey);
    Task ResetAsync(string scenarioId);
}

public interface IUxMetricsService
{
    Task RecordAsync(IList<UxEvent> events);
    Task<IList<TaskMetric>> GetTaskMetricsAsync();
    Task ResetAsync(string iteration);
}

public interface ISecurityPostureClock
{
    DateTime UtcNow { get; }
}

public class SystemClock : ISecurityPostureClock
{
    public DateTime UtcNow => DateTime.UtcNow;
}

/// <summary>Temporary approvers: who may approve for a while without the approve permission.</summary>
public interface IApproverGrantService
{
    /// <summary>Grants in force now.</summary>
    Task<IList<ApproverGrant>> GetActiveAsync();
    /// <summary>The user's grant in force now, or null; null too while preview features are off.</summary>
    Task<ApproverGrant> GetActiveForUserAsync(string userId);
    Task<ApproverGrant> GrantAsync(ApproverGrantRequest request, string grantedById, string grantedBy);
    Task<ApproverGrant> RevokeAsync(string id, string revokedBy);
}

/// <summary>The setup stages of the home: roles, temporary approvers, the signed-in user's approval rights.</summary>
public interface ISetupStatusService
{
    Task<SecurityRoleCounts> GetRoleCountsAsync();
}

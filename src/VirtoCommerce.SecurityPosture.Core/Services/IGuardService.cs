using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>
/// Security Guard: decides on risky operations before they run, keeps the audit trail, and runs the four-eyes flow for
/// guarded operations (request → approval by another person → one-time permit) and for lowering the guard level.
/// </summary>
public interface IGuardService
{
    /// <summary>
    /// Decides on an operation and records the decision. Allow/Notify: go ahead. RequireApproval: a pending request was
    /// created (or the pending one for the same operation reused) and the operation must not run. Block: must not run.
    /// A matching approved permit of the actor turns the answer into Allow and uses the permit up.
    /// Break-glass users and trusted clients are allowed (and recorded with the reason); in lockdown only break-glass.
    /// </summary>
    Task<GuardDecision> EvaluateAsync(GuardContext context, CancellationToken cancellationToken = default);

    Task<GuardStatus> GetStatusAsync();

    /// <summary>
    /// Raising the level takes effect at once (one person). Lowering it needs another person's approval; a break-glass
    /// account may leave lockdown alone. Lockdown needs at least one break-glass account. Returns the new status, or the
    /// status with <see cref="GuardStatus.PendingLevelRequest"/> set when the change waits for approval.
    /// </summary>
    Task<GuardStatus> SetLevelAsync(GuardLevelRequest request, string actor);

    /// <summary>
    /// Custom mode: the operator chooses the action of each rule; the rest works as at Guarded. A change that weakens any
    /// rule (or leaves Strict or Lockdown) waits for another person; otherwise it applies at once. Returns the new status,
    /// with <see cref="GuardStatus.PendingCustomRequest"/> set when the change waits for approval.
    /// </summary>
    Task<GuardStatus> SetCustomAsync(GuardCustomRequest request, string actor);

    Task<GuardEventSearchResult> SearchEventsAsync(GuardEventSearchCriteria criteria);
    Task<GuardRequestSearchResult> SearchRequestsAsync(GuardRequestSearchCriteria criteria);
    Task<GuardRequest> GetRequestAsync(string id);

    /// <summary>Another person than the requester approves. An operation request becomes a permit for PermitMinutes; a level request applies the level.</summary>
    Task<GuardRequest> ApproveAsync(string requestId, string approver, string comment);
    Task<GuardRequest> RejectAsync(string requestId, string approver, string comment);

    /// <summary>The active guard rules (built-in pack and active packs with a `guards:` section).</summary>
    Task<IList<GuardRule>> GetRulesAsync();

    /// <summary>Ends a lockdown whose time is up; called by the maintenance job.</summary>
    Task ExpireAsync();
}

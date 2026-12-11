using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>
/// Security Guard: decides on risky operations before they run, keeps the audit trail, and manages the mode, the operators
/// and their temporary access. Everything that weakens the guard waits for a second person.
/// </summary>
public interface IGuardService
{
    /// <summary>
    /// Decides on an operation and records the decision. Off: Allow, nothing recorded. Observe: matching rules record
    /// (Notify). Protect: a rule with <c>protect: access</c> lets the change through (Allow, recorded) only for an operator
    /// with active access to its group or for a trusted client; an operator without access gets RequireApproval with a
    /// pending access request; anyone else gets Block.
    /// </summary>
    Task<GuardDecision> EvaluateAsync(GuardContext context, CancellationToken cancellationToken = default);

    Task<GuardStatus> GetStatusAsync();

    /// <summary>Raising the mode, and Observe → Off, apply at once; leaving Protect waits for another person.</summary>
    Task<GuardStatus> SetModeAsync(GuardModeRequest request, string actor);

    /// <summary>
    /// Removing operators applies at once and takes them out of every access. Adding operators applies at once outside
    /// Protect (nothing is protected yet); in Protect it always waits for another person.
    /// </summary>
    Task<GuardStatus> SetOperatorsAsync(GuardOperatorsRequest request, string actor);

    /// <summary>
    /// Access for operators. Given by someone who may give it (<paramref name="canGive"/>) to other people: active at once.
    /// Including the actor: waits for another person. Emergency: the actor alone, at most an hour, active at once.
    /// Returns the access (a guard request of kind access).
    /// </summary>
    Task<GuardRequest> GiveAccessAsync(GuardAccessRequest request, string actor, bool canGive);

    /// <summary>Ends an access (or withdraws an access request) early.</summary>
    Task<GuardRequest> RevokeAccessAsync(string id, string actor, string comment);

    /// <summary>Revokes every access and rejects every pending access request; the caller signs out backoffice users.</summary>
    Task<GuardEmergencyResult> EmergencyStopAsync(string actor, string comment);

    Task<GuardEventSearchResult> SearchEventsAsync(GuardEventSearchCriteria criteria);
    Task<GuardRequestSearchResult> SearchRequestsAsync(GuardRequestSearchCriteria criteria);
    Task<GuardRequest> GetRequestAsync(string id);

    /// <summary>
    /// Another person than the requester (and than the people the request is about) approves: access starts for its
    /// length, a mode request applies the mode, an operator request adds the operators.
    /// </summary>
    Task<GuardRequest> ApproveAsync(string requestId, string approver, string comment);
    Task<GuardRequest> RejectAsync(string requestId, string approver, string comment);

    /// <summary>The requester takes back a pending request of their own.</summary>
    Task<GuardRequest> WithdrawAsync(string requestId, string actor, string comment);

    /// <summary>The active guard rules (built-in pack and active packs with a `guards:` section).</summary>
    Task<IList<GuardRule>> GetRulesAsync();

    /// <summary>Expires pending requests and ended access; called by the maintenance job.</summary>
    Task ExpireAsync();
}

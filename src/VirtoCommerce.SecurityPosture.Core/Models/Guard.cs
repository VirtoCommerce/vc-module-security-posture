using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

// Security Guard: risky security operations are checked before they happen, at the level the installation runs on.
// Level 0 Observe (default on a new installation): everything is recorded, nothing is blocked.
// Level 1 Guarded: privilege escalations need a second person; other risky operations are recorded.
// Level 2 Strict: level 1, plus every guarded operation needs approval and sign-in/admin APIs are rate limited.
// Level 3 Lockdown: guarded operations are blocked, sign-in is limited to break-glass accounts; ends on its own after the set time.

public enum GuardLevel
{
    Observe = 0,
    Guarded = 1,
    Strict = 2,
    Lockdown = 3,
}

/// <summary>What the guard does with an operation that matches a rule.</summary>
public enum GuardAction
{
    Allow,
    Notify,
    RequireApproval,
    Block,
}

/// <summary>The operations the guard sees. Names are the `on:` values of guard rules.</summary>
public static class GuardOperations
{
    public const string UserChanging = "user.changing";          // create, update, delete of a platform user (old and new state)
    public const string UserPassword = "user.password";          // an administrator sets or resets another user's password
    public const string RoleChanging = "role.changing";          // role created, updated (permissions) or deleted
    public const string ApiKeySaving = "apikey.saving";          // API key created, changed, regenerated or re-activated
    public const string OAuthAppSaving = "oauthapp.saving";      // OAuth application created or changed
    public const string ModuleChanging = "module.changing";      // module install, update, uninstall
    public const string SettingSaving = "setting.saving";        // global setting values saved
    public const string Impersonation = "user.impersonating";    // sign in on behalf of another user
    public const string SignIn = "user.signin";                  // password sign-in (used by lockdown and rate limits)
    public const string LevelChanging = "guard.level";           // the guard level itself changed (audit trail only; no rules)
}

/// <summary>A guard rule from a rule pack (`guards:` section): CEL over the operation context, an action per level.</summary>
public class GuardRule
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public string On { get; set; }
    /// <summary>CEL over `op` (operation name), `actor`, `client`, `target`, `old`, `new` (maps); true when the rule applies.</summary>
    public string When { get; set; }
    public string Severity { get; set; }
    /// <summary>Action per level, keys "0".."3"; a missing level falls back to the nearest lower level, then Notify.</summary>
    public IDictionary<string, GuardAction> Actions { get; set; } = new Dictionary<string, GuardAction>();
    public string PackId { get; set; }
    public string PackVersion { get; set; }
}

/// <summary>One risky operation as the guard sees it, before it runs.</summary>
public class GuardContext
{
    public string Operation { get; set; }
    /// <summary>User name of the person (or agent) doing it; null for anonymous requests.</summary>
    public string Actor { get; set; }
    /// <summary>OAuth client id of the request, when known (integrations are allow-listed by it).</summary>
    public string Client { get; set; }
    public string IpAddress { get; set; }
    /// <summary>The object changed: user name, role name, key id, client id, module id, setting name.</summary>
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    public IDictionary<string, object> Old { get; set; } = new Dictionary<string, object>();
    public IDictionary<string, object> New { get; set; } = new Dictionary<string, object>();
    /// <summary>What happens, in a sentence an approver understands: "Make elena.novak an Administrator".</summary>
    public string Summary { get; set; }
    /// <summary>True when the operation already happened (detected after the fact, e.g. from a platform event).</summary>
    public bool AfterTheFact { get; set; }
}

/// <summary>The guard's answer for one operation.</summary>
public class GuardDecision
{
    public GuardAction Action { get; set; }
    public GuardLevel Level { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    /// <summary>Set when the operation waits for a second person: the request to approve.</summary>
    public string RequestId { get; set; }
    public string RequestNumber { get; set; }
    /// <summary>Set when an approved request (a permit) let the operation through.</summary>
    public string PermitId { get; set; }
    public string Message { get; set; }
    public string EventId { get; set; }

    public bool Allowed => Action is GuardAction.Allow or GuardAction.Notify;
}

public enum GuardRequestState
{
    Pending,
    Approved,
    Rejected,
    Used,
    Expired,
}

/// <summary>Kinds of guard requests: a blocked operation, or lowering the guard level (leaving lockdown).</summary>
public static class GuardRequestKinds
{
    public const string Operation = "operation";
    public const string LowerLevel = "level";
    /// <summary>Custom rules that weaken at least one rule, waiting for a second person.</summary>
    public const string CustomRules = "custom";
}

/// <summary>
/// A guarded operation waiting for a second person. Once approved it is a permit: the requester repeats the same
/// operation (same actor, operation, target and new state) within the permit time, once.
/// </summary>
public class GuardRequest : AuditableEntity
{
    public string Number { get; set; }
    public string Kind { get; set; }
    public string Operation { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    public string Summary { get; set; }
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    /// <summary>Hash of actor, operation, target and the new state; the repeated operation must match it.</summary>
    public string Fingerprint { get; set; }
    public string RequestedBy { get; set; }
    public string Client { get; set; }
    public GuardRequestState State { get; set; }
    public string DecidedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public string Comment { get; set; }
    /// <summary>Approved: the permit is valid until then. Pending: the request expires then.</summary>
    public DateTime? ExpiresDate { get; set; }
    public DateTime? UsedDate { get; set; }
    /// <summary>For level requests: the level asked for.</summary>
    public GuardLevel? Level { get; set; }
    public IDictionary<string, object> Old { get; set; }
    public IDictionary<string, object> New { get; set; }
}

/// <summary>Everything the guard decided, for the audit trail and the Guard screen.</summary>
public class GuardEvent : Entity
{
    public DateTime CreatedDate { get; set; }
    public string Operation { get; set; }
    public GuardAction Action { get; set; }
    public GuardLevel Level { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    public string Severity { get; set; }
    public string Actor { get; set; }
    public string Client { get; set; }
    public string IpAddress { get; set; }
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    public string Summary { get; set; }
    public string RequestId { get; set; }
    public string PermitId { get; set; }
    public bool AfterTheFact { get; set; }
    /// <summary>Why it was let through without a rule: "break-glass", "trusted client", "permit".</summary>
    public string Reason { get; set; }
}

public class GuardStatus
{
    public GuardLevel Level { get; set; }
    /// <summary>Lockdown ends on its own at this time.</summary>
    public DateTime? LockdownUntil { get; set; }
    public IList<string> BreakGlassUsers { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];
    public int PermitMinutes { get; set; }
    public IList<GuardRule> Rules { get; set; } = [];
    public int PendingRequests { get; set; }
    /// <summary>Counts of the last 7 days by action (Notify, RequireApproval, Block).</summary>
    public IDictionary<string, int> LastWeek { get; set; } = new Dictionary<string, int>();
    /// <summary>A lower level asked for and waiting for a second person.</summary>
    public GuardRequest PendingLevelRequest { get; set; }
    /// <summary>Custom mode: each rule does what the operator chose; the rest of the guard works as at Guarded.</summary>
    public bool CustomMode { get; set; }
    /// <summary>The operator's action per rule in custom mode; a rule not listed does what it does at Guarded.</summary>
    public IList<GuardRuleAction> CustomActions { get; set; } = [];
    /// <summary>Custom rules asked for and waiting for a second person.</summary>
    public GuardRequest PendingCustomRequest { get; set; }
    /// <summary>Guard events of the last 7 days per rule, to show what another level would have done.</summary>
    public IList<GuardRuleCount> LastWeekByRule { get; set; } = [];
}

/// <summary>A rule and the action chosen for it.</summary>
public class GuardRuleAction
{
    public string RuleId { get; set; }
    public GuardAction Action { get; set; }
}

public class GuardRuleCount
{
    public string RuleId { get; set; }
    public int Count { get; set; }
}

/// <summary>Turns custom mode on or off and sets the action per rule.</summary>
public class GuardCustomRequest
{
    public bool Enabled { get; set; }
    public IList<GuardRuleAction> Actions { get; set; } = [];
    public string Comment { get; set; }
}

public class GuardEventSearchCriteria
{
    public string Keyword { get; set; }
    public IList<GuardAction> Actions { get; set; }
    public string Operation { get; set; }
    public DateTime? Since { get; set; }
    public int Skip { get; set; }
    public int Take { get; set; } = 50;
}

public class GuardEventSearchResult : GenericSearchResult<GuardEvent>
{
}

public class GuardRequestSearchCriteria
{
    public IList<GuardRequestState> States { get; set; }
    public string RequestedBy { get; set; }
    public int Skip { get; set; }
    public int Take { get; set; } = 50;
}

public class GuardRequestSearchResult : GenericSearchResult<GuardRequest>
{
}

public class GuardLevelRequest
{
    public GuardLevel Level { get; set; }
    public string Comment { get; set; }
    /// <summary>Lockdown only: hours until it ends on its own (default from settings).</summary>
    public int? Hours { get; set; }
}

public class GuardDecisionRequest
{
    public string Comment { get; set; }
}

/// <summary>The answer of `sessions/revoke`: how many backoffice users were signed out.</summary>
public class GuardSessionRevokeResult
{
    public int Count { get; set; }
}

using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

// Security Guard: risky security operations are checked before they happen, in the mode the installation runs in.
// Off: nothing is checked or recorded. Observe (default on a new installation): everything is recorded, nothing is blocked.
// Protect: a risky change goes through only for an operator with active access to its group; rate limits are on.

public enum GuardMode
{
    Off = -1,
    Observe = 0,
    Protect = 1,
}

/// <summary>What the guard does with an operation that matches a rule.</summary>
public enum GuardAction
{
    Allow,
    Notify,
    RequireApproval,
    Block,
}

/// <summary>What a rule does in Protect mode.</summary>
public enum GuardProtect
{
    /// <summary>The change needs active access of an operator.</summary>
    Access,
    /// <summary>The change is only recorded.</summary>
    Notify,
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
    public const string SignIn = "user.signin";                  // password sign-in (rate limits only)
    public const string ModeChanging = "guard.mode";             // the guard mode changed (audit trail only; no rules)
    public const string OperatorsChanging = "guard.operators";   // operators added or removed (audit trail only)
    public const string AccessChanging = "guard.access";         // access given, revoked; emergency stop (audit trail only)
}

/// <summary>Groups of guarded operations access is given for.</summary>
public static class GuardAccessGroups
{
    public const string All = "all";
    public const string Users = "users";
    public const string Keys = "keys";
    public const string Modules = "modules";
    public const string Settings = "settings";
    public const string Impersonation = "impersonation";

    public static readonly IReadOnlyList<string> Groups = [Users, Keys, Modules, Settings, Impersonation];

    /// <summary>The group of an operation; null for operations access does not cover.</summary>
    public static string Of(string operation) => operation switch
    {
        GuardOperations.UserChanging or GuardOperations.UserPassword or GuardOperations.RoleChanging => Users,
        GuardOperations.ApiKeySaving or GuardOperations.OAuthAppSaving => Keys,
        GuardOperations.ModuleChanging => Modules,
        GuardOperations.SettingSaving => Settings,
        GuardOperations.Impersonation => Impersonation,
        _ => null,
    };

    public static bool IsKnown(string group) =>
        string.Equals(group, All, StringComparison.OrdinalIgnoreCase) || Groups.Contains(group, StringComparer.OrdinalIgnoreCase);

    /// <summary>True when the groups given include the group (or all).</summary>
    public static bool Covers(IEnumerable<string> given, string group) =>
        group is not null && given is not null
        && given.Any(g => string.Equals(g, All, StringComparison.OrdinalIgnoreCase) || string.Equals(g, group, StringComparison.OrdinalIgnoreCase));
}

/// <summary>A guard rule from a rule pack (`guards:` section): CEL over the operation context and what a match does in Protect mode.</summary>
public class GuardRule
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public string On { get; set; }
    /// <summary>CEL over `op` (operation name), `actor`, `client`, `target`, `old`, `new` (maps); true when the rule applies.</summary>
    public string When { get; set; }
    public string Severity { get; set; }
    /// <summary>What a match does in Protect mode: needs access (default) or is only recorded.</summary>
    public GuardProtect Protect { get; set; } = GuardProtect.Access;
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
    public GuardMode Mode { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    /// <summary>Set when the operator needs access: the access request waiting for another person.</summary>
    public string RequestId { get; set; }
    public string RequestNumber { get; set; }
    /// <summary>Set when active access let the operation through: the access (a guard request of kind access).</summary>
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
    Revoked,
}

/// <summary>Kinds of guard requests.</summary>
public static class GuardRequestKinds
{
    /// <summary>Access of operators to groups of operations; approved, it runs until <see cref="GuardRequest.ExpiresDate"/>.</summary>
    public const string Access = "access";
    /// <summary>Leaving Protect mode, waiting for a second person.</summary>
    public const string LowerMode = "level";
    /// <summary>Adding operators, waiting for a second person.</summary>
    public const string Operators = "operators";
}

/// <summary>Keys of <see cref="GuardRequest.New"/> for access and operator requests.</summary>
public static class GuardRequestKeys
{
    public const string Users = "users";
    public const string Groups = "groups";
    public const string Hours = "hours";
    public const string Emergency = "emergency";
    public const string Add = "add";
}

/// <summary>
/// Something waiting for a second person (access, leaving Protect, new operators), or access itself: an approved access
/// request lets its operators make the changes of its groups until it expires.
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
    public string RequestedBy { get; set; }
    public string Client { get; set; }
    public GuardRequestState State { get; set; }
    public string DecidedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public string Comment { get; set; }
    /// <summary>Approved access: it ends then. Pending: the request expires then.</summary>
    public DateTime? ExpiresDate { get; set; }
    public DateTime? UsedDate { get; set; }
    /// <summary>For mode requests: the mode asked for.</summary>
    public GuardMode? Mode { get; set; }
    public IDictionary<string, object> Old { get; set; }
    public IDictionary<string, object> New { get; set; }
}

/// <summary>Everything the guard decided, for the audit trail and the Guard screen.</summary>
public class GuardEvent : Entity
{
    public DateTime CreatedDate { get; set; }
    public string Operation { get; set; }
    public GuardAction Action { get; set; }
    public GuardMode Mode { get; set; }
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
    /// <summary>Why it was let through: "trusted client", "access GR-0012", "emergency access GR-0013".</summary>
    public string Reason { get; set; }
}

public class GuardStatus
{
    public GuardMode Mode { get; set; }
    /// <summary>The people who may get access and make risky changes in Protect mode.</summary>
    public IList<string> Operators { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];
    /// <summary>Access running now.</summary>
    public IList<GuardAccess> ActiveAccess { get; set; } = [];
    public IList<GuardRule> Rules { get; set; } = [];
    public int PendingRequests { get; set; }
    /// <summary>Counts of the last 7 days by action (Notify, RequireApproval, Block).</summary>
    public IDictionary<string, int> LastWeek { get; set; } = new Dictionary<string, int>();
    /// <summary>Leaving Protect, waiting for a second person.</summary>
    public GuardRequest PendingModeRequest { get; set; }
    /// <summary>New operators waiting for a second person.</summary>
    public GuardRequest PendingOperatorRequest { get; set; }
    /// <summary>Guard events of the last 7 days per rule.</summary>
    public IList<GuardRuleCount> LastWeekByRule { get; set; } = [];
}

/// <summary>Access of operators to groups of risky operations, until it ends.</summary>
public class GuardAccess
{
    public string Id { get; set; }
    public string Number { get; set; }
    public IList<string> Users { get; set; } = [];
    public IList<string> Groups { get; set; } = [];
    public int Hours { get; set; }
    public GuardRequestState State { get; set; }
    public bool Emergency { get; set; }
    public string RequestedBy { get; set; }
    /// <summary>Who gave or approved it; the operator themself for emergency access.</summary>
    public string GivenBy { get; set; }
    public DateTime? GivenDate { get; set; }
    public DateTime? Until { get; set; }
    public string Reason { get; set; }
}

public class GuardRuleCount
{
    public string RuleId { get; set; }
    public int Count { get; set; }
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

public class GuardModeRequest
{
    public GuardMode Mode { get; set; }
    public string Comment { get; set; }
}

/// <summary>Adds and removes operators: removing applies at once, adding (but the first operator) waits for a second person.</summary>
public class GuardOperatorsRequest
{
    public IList<string> Add { get; set; } = [];
    public IList<string> Remove { get; set; } = [];
    public string Comment { get; set; }
}

/// <summary>Access for operators to groups of risky operations.</summary>
public class GuardAccessRequest
{
    public IList<string> Users { get; set; } = [];
    public IList<string> Groups { get; set; } = [];
    /// <summary>1 to 24; emergency access lasts at most 1.</summary>
    public int Hours { get; set; } = 1;
    public string Reason { get; set; }
    /// <summary>An operator opens access for themself alone, without a second person, for at most an hour.</summary>
    public bool Emergency { get; set; }
}

public class GuardDecisionRequest
{
    public string Comment { get; set; }
}

/// <summary>The answer of the emergency stop: access revoked, access requests rejected, backoffice users signed out.</summary>
public class GuardEmergencyResult
{
    public int AccessRevoked { get; set; }
    public int RequestsRejected { get; set; }
    public int SignedOut { get; set; }
}

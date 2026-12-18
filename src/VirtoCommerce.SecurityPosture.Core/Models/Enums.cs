namespace VirtoCommerce.SecurityPosture.Core.Models;

public enum Severity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

public enum CheckOutcome
{
    Pass,
    Fail,
    Error,
    NotApplicable,
    Disabled,
}

public enum FindingState
{
    Open,
    InProgress,
    FixProposed,
    Fixed,
    Resolved,
    RiskAccepted,
    FalsePositive,
    Regressed,
}

public enum AssessmentState
{
    Queued,
    Running,
    Completed,
    CompletedWithErrors,
    Skipped,
    Cancelled,
    Failed,
}

public enum ChangeState
{
    PendingApproval,
    Approved,
    Applied,
    Verified,
    Failed,
    Rejected,
    RolledBack,
    Expired,
}

public enum RiskAcceptanceState
{
    Pending,
    Approved,
    Rejected,
    Expired,
    Revoked,
}

public enum RemediationKind
{
    Automatic,
    Guided,
    Hosting,
}

public enum RulePackState
{
    Staged,
    Active,
    Superseded,
    Rejected,
    Dismissed,
}

public enum RuleSourceKind
{
    Builtin,
    LocalFolder,
    Feed,
    GitHubRepository,
    GitHubAdvisories,
    Osv,
    Kev,
}

public enum ActorType
{
    User,
    Agent,
    System,
}

public static class ControlCategories
{
    public const string IdentityAccess = "IdentityAccess";
    public const string SessionsTokens = "SessionsTokens";
    public const string ApiIntegrations = "ApiIntegrations";
    public const string AiAgents = "AiAgents";
    public const string DataProtection = "DataProtection";
    public const string ApplicationHardening = "ApplicationHardening";
    public const string ModulesSupplyChain = "ModulesSupplyChain";
    public const string MonitoringAudit = "MonitoringAudit";
    public const string StorefrontXapi = "StorefrontXapi";
    public const string Hosting = "Hosting";

    public static string[] All { get; } =
    [
        IdentityAccess, SessionsTokens, ApiIntegrations, AiAgents, DataProtection,
        ApplicationHardening, ModulesSupplyChain, MonitoringAudit, StorefrontXapi, Hosting,
    ];
}

public static class AssessmentTriggers
{
    public const string Manual = "manual";
    public const string Schedule = "schedule";
    public const string Startup = "startup";
    public const string Change = "change";
    public const string Agent = "agent";
    public const string Emulator = "emulator";
    public const string RulePack = "rule-pack";
}

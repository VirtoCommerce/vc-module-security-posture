namespace VirtoCommerce.SecurityPosture.Core.Models;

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

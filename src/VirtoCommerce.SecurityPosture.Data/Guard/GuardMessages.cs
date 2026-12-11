using System;
using System.Collections.Generic;
using System.Globalization;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>The sentences the guard answers with: shown to the person whose operation was stopped, and in the audit trail.</summary>
internal static class GuardMessages
{
    public static string What(GuardContext context)
    {
        if (!string.IsNullOrWhiteSpace(context.Summary))
        {
            return context.Summary.Trim().TrimEnd('.');
        }
        var target = context.TargetName ?? context.TargetKey;
        return string.IsNullOrEmpty(target) ? context.Operation : $"{context.Operation} on {target}";
    }

    public static string NeedsAccess(GuardContext context, string group, string number) =>
        $"{What(context)}: Security Guard is in Protect mode and you have no access to {GroupName(group)}. "
        + $"Request {number} for access is waiting in Security › Approvals; repeat the change after another person approves it.";

    public static string OnlyOperators(GuardContext context) =>
        $"{What(context)}: Security Guard is in Protect mode and only its operators can make this change. Ask a security officer.";

    public static string Recorded(GuardContext context, GuardRule rule) =>
        context.AfterTheFact
            ? $"Recorded after the fact ({rule?.Id}): {What(context)}."
            : $"Recorded ({rule.Id}, {rule.Title}): {What(context)}.";

    public static string ByAccess(string number) => $"Allowed: access {number} is active; the change is recorded.";

    public static string TrustedClient(string client) =>
        $"Allowed for the trusted integration {client}; the use is recorded.";

    public static string GroupName(string group) => group switch
    {
        GuardAccessGroups.All => "all risky changes",
        GuardAccessGroups.Users => "users and roles",
        GuardAccessGroups.Keys => "API keys and OAuth applications",
        GuardAccessGroups.Modules => "modules",
        GuardAccessGroups.Settings => "security settings",
        GuardAccessGroups.Impersonation => "signing in as another user",
        _ => group,
    };

    public static string GroupNames(IEnumerable<string> groups) => string.Join(", ", System.Linq.Enumerable.Select(groups, GroupName));

    public static string Access(IEnumerable<string> users, IEnumerable<string> groups, int hours) =>
        $"Access for {string.Join(", ", users)} to {GroupNames(groups)} for {hours} h";

    public static string Format(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
}

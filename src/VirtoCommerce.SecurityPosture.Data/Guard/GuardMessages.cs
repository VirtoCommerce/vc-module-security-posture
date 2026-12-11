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

    public const string ApprovalsPath = "/apps/admin-shell/#/security-approvals";
    public const string GuardPath = "/apps/admin-shell/#/security-guard";

    public static string OnlyOperators(GuardContext context) =>
        $"{What(context)}: Security Guard is in Protect mode and only operators can make this change. "
        + $"Ask a security officer to make you a temporary operator, or ask for it yourself in Admin Shell › Security › Security Guard ({GuardPath}); "
        + "repeat the change after that.";

    public static string PermanentOperator(string user) => $"Allowed: {user} is a permanent operator; the change is recorded.";

    public static string Recorded(GuardContext context, GuardRule rule) =>
        context.AfterTheFact
            ? $"Recorded after the fact ({rule?.Id}): {What(context)}."
            : $"Recorded ({rule.Id}, {rule.Title}): {What(context)}.";

    public static string ByAccess(string number) => $"Allowed: access {number} is active; the change is recorded.";

    public static string TrustedClient(string client) =>
        $"Allowed for the trusted integration {client}; the use is recorded.";

    public static string Access(IEnumerable<string> users, int hours) =>
        $"Access for {string.Join(", ", users)} for {hours} h";

    public static string Format(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
}

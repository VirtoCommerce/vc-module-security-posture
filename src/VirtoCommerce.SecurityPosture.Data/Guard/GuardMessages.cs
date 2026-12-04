using System;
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

    public static string NeedsApproval(GuardContext context, string number) =>
        $"{What(context)}: this needs a second person's approval. Request {number} is waiting in Security › Approvals; repeat the change after it is approved.";

    public static string Blocked(GuardContext context, GuardRule rule) =>
        $"Blocked by Security Guard ({rule.Id}, {rule.Title}): {What(context)}.";

    public static string Lockdown(DateTime? until) => until is null
        ? "Blocked: the installation is in lockdown."
        : $"Blocked: the installation is in lockdown until {Format(until.Value)}.";

    public static string Recorded(GuardContext context, GuardRule rule) =>
        context.AfterTheFact
            ? $"Recorded after the fact ({rule?.Id ?? "lockdown"}): {What(context)}."
            : $"Recorded ({rule.Id}, {rule.Title}): {What(context)}.";

    public static string Permit(string number) =>
        $"Allowed: request {number} was approved; the approval is now used up.";

    public static string BreakGlass(string actor) =>
        $"Allowed for the break-glass account {actor}; the use is recorded.";

    public static string TrustedClient(string client) =>
        $"Allowed for the trusted integration {client}; the use is recorded.";

    public static string Format(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    public static string LevelName(GuardLevel level) => $"{(int)level} {level}";
}

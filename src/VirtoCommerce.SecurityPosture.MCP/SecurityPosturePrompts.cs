using System.ComponentModel;
using Microsoft.AspNetCore.Authorization;
using ModelContextProtocol.Server;
using VirtoCommerce.MCP.Core;
using VirtoCommerce.MCP.Core.Attributes;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.MCP;

/// <summary>The security officer's routines, offered by MCP clients as slash commands.</summary>
[McpServerPromptType]
[McpScope(McpScopes.Admin)]
[Authorize(Permissions.Read)]
public static class SecurityPosturePrompts
{
    [McpServerPrompt(Name = "weekly_posture_brief")]
    [Description("Monday security review: what changed, what regressed, what is late, and the next three actions.")]
    public static string WeeklyPostureBrief() => // NOSONAR S3400: an MCP prompt must be a method the SDK finds by its attribute
        """
        Run my weekly security posture review.

        1. Call get_posture_summary.
        2. Call compare_assessments to see what started failing and what got fixed.
        3. Call list_findings with past_due true.

        Then write the review for me:
        - First line: the score, its change this week and the target.
        - Regressions first: each one with what changed and when.
        - Late findings: owner and how late.
        - At most three next actions, each with the points it adds and whether it can be fixed automatically.

        Do not change anything. Ask me which actions to take; fixes are requested for another person's approval.
        """;

    [McpServerPrompt(Name = "triage_critical")]
    [Description("Explain the open critical and high findings and propose owners and fixes.")]
    public static string TriageCritical() => // NOSONAR S3400: an MCP prompt must be a method the SDK finds by its attribute
        """
        Triage my critical and high findings.

        1. Call list_findings with severity Critical, then with severity High.
        2. For each of the first five, call get_finding.

        For each finding write two lines: what is wrong and why it matters, then the fix (automatic, guided or hosting) and who should own it.
        Ask me before assigning anyone or requesting any fix.
        """;

    [McpServerPrompt(Name = "investigate_regression")]
    [Description("Find out what made a control fail again: what changed, when and who.")]
    public static string InvestigateRegression([Description("Finding id; leave empty for every regressed finding.")] string finding_id = null) =>
        $"""
        Investigate {(string.IsNullOrEmpty(finding_id) ? "every regressed finding" : $"finding {finding_id}")}.

        1. Call list_findings with state Regressed{(string.IsNullOrEmpty(finding_id) ? "" : $" (or get_finding {finding_id})")}.
        2. Call compare_assessments and get_finding to read the evidence and the history.
        3. If the change could be a sign-in or account problem, call investigate_signins.

        Tell me what changed, when it was first seen, which assessment trigger caught it (deployment, setting change, schedule),
        and the fastest safe fix. Do not request the fix without asking me.
        """;

    [McpServerPrompt(Name = "prepare_audit")]
    [Description("Get ready for a PCI DSS (or another framework) audit: coverage, gaps, accepted risks and the evidence pack.")]
    public static string PrepareAudit([Description("Framework id, for example pci-dss-4.0.1.")] string framework = "pci-dss-4.0.1") =>
        $"""
        Prepare me for the {framework} audit.

        1. Call get_compliance_coverage with framework {framework}.
        2. Call list_findings with state RiskAccepted and with state Open.
        3. Ask me whether to create the evidence pack; if I agree, call export_evidence_pack.

        Write: requirements passing, failing and accepted; the failing requirements with the finding behind each; accepted risks and when
        they expire. Say clearly that the requirement mapping is not verified by an assessor.
        """;
}

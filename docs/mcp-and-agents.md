# MCP and AI agents

When the MCP module (`VirtoCommerce.MCP` 3.1004.0 or later) is installed, Security Posture adds its tools and prompts to the back-office MCP scope `admin`, served at `/admin/mcp`. A security officer can then ask an agent such as Claude for the weekly brief, a triage or a fix request. Reading is free; every change waits for a person.

Without the MCP module nothing of this is registered, and the MCP assemblies are not loaded.

## Connect an agent

Connection, sign-in and the approval queue belong to the MCP module; see its [README](https://github.com/VirtoCommerce/vc-module-mcp#connect-an-ai-agent). In short:

1. An administrator registers the agent once as an OAuth application in **Security › OAuth applications**, with the agent's redirect URL and the `/admin/mcp` endpoint as resource.
2. The user adds the endpoint `https://<platform host>/admin/mcp` and the OAuth client id in the agent (for example a custom connector in Claude).
3. The agent signs the user in with the platform's OAuth (authorization code with PKCE). The token is issued for that endpoint.
4. Tools run as that user, with that user's permissions. A user without `security-posture:read` sees no Security Posture tools.

## Tools

| Tool | Permission | Kind | What it does |
|---|---|---|---|
| `get_posture_summary` | `security-posture:read` | Read | Score, weekly change and target, open findings by severity, regressions, past due, categories, top actions, what waits for approval in **Security › Approvals** |
| `list_findings` | `security-posture:read` | Read | Findings by category, severity, state, past due, keyword or control id, with their due dates; paged. A missing platform update is a finding of `VC-SC-003`, `VC-SC-004` or `VC-SC-005` that names the update, such as *Stable 16 (3.1076.28)* |
| `get_finding` | `security-posture:read` | Read | One finding with evidence, history, fix, advisories, change requests and risk acceptances |
| `explain_control` | `security-posture:read` | Read | What a control checks, why, the fix and the framework references |
| `compare_assessments` | `security-posture:read` | Read | What started failing and what got fixed between two assessments |
| `get_compliance_coverage` | `security-posture:read` | Read | Requirements passing, failing and accepted per framework |
| `investigate_signins` | `platform:security:sign_in_log:read` | Read | Failed sign-ins of the last 1–30 days, by user and reason |
| `list_rule_updates` | `security-posture:read` | Read | Staged rule pack versions with their diff |
| `run_assessment` | `security-posture:assess` | Confirmation | Runs an assessment now |
| `propose_remediation` | `security-posture:remediate` | Confirmation | Requests the automatic fix of an open, in-progress or regressed finding, or with `preview_only` shows what would change. Another person approves it in **Security › Approvals**. Imported findings have no automatic fix |
| `request_risk_acceptance` | `security-posture:accept-risk` | Confirmation | Asks to accept a finding's risk until a date (at most 90 days); another person approves it in **Security › Approvals** |
| `draft_custom_rule` | `security-posture:manage` | Confirmation | Tests a CEL expression on the current facts; with `save`, stages it as a custom rule |
| `activate_rule_pack` | `security-posture:manage` | Approval | Activates a staged rule pack version |
| `export_evidence_pack` | `security-posture:evidence` | Confirmation | Creates an evidence pack for a framework and period (default: last 90 days) |
| `guard_status` | `security-posture:read` | Read | Security Guard now: the mode (Off, Observe, Protect), `permanent_operators` (from the server configuration `SecurityPosture:Guard:Operators`), `temporary_operators` (Backoffice users a security officer gave 1 to 24 hours; emergency access is marked), trusted clients, requests waiting for a second person and the last 7 days |

Kinds:

* **Read** — runs at once and changes nothing.
* **Confirmation** — the MCP module asks the user to confirm in the chat before the call runs (with clients that support it).
* **Approval** — the call does not run. The MCP module stores it as a pending change with a dry-run preview (current and new active version, score before and after, findings that will open) and gives the agent a change id. A second person approves it in **Agent approvals** of the MCP module.

## What needs a human

No tool lets an agent apply a change on its own:

| Action | How the agent starts it | Who completes it |
|---|---|---|
| Fix a finding | `propose_remediation` creates a change request | Another person with `security-posture:approve`, in **Security › Approvals** (or REST). The requester can't approve their own request |
| Accept a risk | `request_risk_acceptance` creates a pending risk acceptance | Another person with `security-posture:approve`, in **Security › Approvals** |
| Activate a custom rule | `draft_custom_rule` with `save` stages a version | Another person with `security-posture:manage` activates it in **Security › Rules**; the author can't |
| Activate a rule pack | `activate_rule_pack` | A second person approves it in the MCP module's **Agent approvals** |

There are no MCP tools to approve, reject or roll back a change or a risk acceptance, to mark a finding as false positive (an approver's decision, `security-posture:approve`), or to change sources, the profile, Security Guard or the emulator. These stay in the back office and the REST API.

Changes made through MCP are recorded in the finding's history with actor type `Agent` and the client (`MCP (<client id>)`).

## Prompts

The module adds four prompts; MCP clients offer them as slash commands. They need `security-posture:read`.

| Prompt | Arguments | What it asks the agent to do |
|---|---|---|
| `weekly_posture_brief` | — | Summary, comparison and past-due findings, written as a weekly review with at most three next actions; changes nothing |
| `triage_critical` | — | Explain the open Critical and High findings and propose fixes; asks before acting |
| `investigate_regression` | `finding_id` (optional) | What made a control fail again, when, and the fastest safe fix |
| `prepare_audit` | `framework` (default `pci-dss-4.0.1`) | Coverage, gaps, accepted risks; asks before creating the evidence pack |

## The agents as a control

The module also checks the agents' setup:

* The `mcp` fact area lists every registered MCP tool with `readOnly`, `destructive`, `requiresApproval` and `enabled`.
* `VC-AI-002` fails when a tool that changes data is enabled without approval or confirmation, and names those tools as evidence.
* `VC-AI-001` fails when client ID metadata documents are enabled without a list of allowed hosts (`Authorization:ClientRegistration:ClientIdMetadataDocuments:AllowedHosts`).

## Usage counts

Each tool call is recorded as a timing event (channel `mcp`, type `tool-call`) so the UX metrics can compare the agent with the UI. A failure to record never breaks the call. See [Lab and demo](lab-and-demo.md).

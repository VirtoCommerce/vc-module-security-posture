# Persona, tasks and click budgets

Security Posture is designed for one primary person and measured against the tasks that person does every week. Every UI iteration is scored against the click budgets below; every MCP iteration against the number of prompts and tool calls.

## Primary persona: the security officer

| | |
|---|---|
| **Name (fictional)** | Elena Novak |
| **Role** | Head of IT Security and Compliance at a mid-size B2B distributor running Virto Commerce (fictional company: Northwind Industrial Supply, 3 stores, 40 back-office users, 6 integrations) |
| **Reports to** | CIO; answers to the PCI DSS assessor once a year and to customers' security questionnaires every month |
| **Owns** | Back-office access, integrations' credentials, AI agents' access, audit evidence. Doesn't deploy code; the platform team (2 people) and an implementation partner do. |
| **Platform permissions** | `security-posture:*` except `approve` on her own requests; `platform:security:read`; sign-in log read |
| **Devices** | Desktop (1440 px) for the weekly review and audits; phone for approvals and alerts, often between meetings |
| **Tools she already uses** | Microsoft Defender Secure Score, Jira, Claude (desktop and phone) with company MCP connectors |
| **Weekly rhythm** | Monday: posture review (20 min). Daily: new Critical alerts. Monthly: questionnaire answers. Quarterly: evidence for audit, access review. |
| **Goals** | Know within an hour when a deployment weakens security; fix without breaking production; prove compliance without days of screenshots |
| **Frustrations today** | Settings spread over many screens; no history of who changed what; checklists in Word; can't tell whether a Virto advisory affects her installation |
| **Success for her** | No Critical finding past SLA; every change approved by a second person; evidence pack in minutes |

## Secondary personas

| Persona | Role in the product | Main tasks | Device |
|---|---|---|---|
| **Tomas Berg**, platform administrator | Approves or rejects changes the officer requests; owns hosting settings | Approve a change, see why a hosting control fails | Phone and desktop |
| **Auditor** (external QSA), read only | Reads coverage and evidence | Open framework coverage, download evidence | Desktop |
| **AI agent** acting for Elena (Claude through MCP) | Reads posture, proposes fixes, drafts rules; never applies | Weekly brief, triage, regression investigation | — |

## Tasks and budgets

Clicks count every click or tap from the Backoffice home (signed in) until the task is done; typing doesn't count, choosing a value from a list counts as one. "MCP" counts prompts the person writes and tool calls the agent makes.

| # | Task | Persona | UI budget (desktop) | UI budget (phone) | MCP budget |
|---|---|---|---|---|---|
| T1 | Morning check: is anything new or critical? | Elena | 1 | 2 | 1 prompt, ≤ 2 tool calls |
| T2 | Triage a new Critical finding: understand it and decide what to do | Elena | 4 | 5 | 1 prompt, ≤ 3 tool calls |
| T3 | Request a fix for an automatic finding | Elena | 3 | 4 | 1 prompt, ≤ 2 tool calls (+ approval) |
| T4 | Approve a requested change | Tomas | 3 | 3 | approval stays in the UI |
| T5 | Accept a risk until a date with a reason | Elena | 4 | 5 | 1 prompt, ≤ 2 tool calls (+ approval) |
| T6 | Investigate a regression: what changed, when, who | Elena | 3 | 4 | 1 prompt, ≤ 3 tool calls |
| T7 | Review a rule pack update and activate it | Elena | 4 | 5 | 1 prompt, ≤ 2 tool calls (+ approval) |
| T8 | Export a PCI DSS evidence pack | Elena / Auditor | 3 | 4 | 1 prompt, 1 tool call |
| T9 | Connect a GitHub repository as a rule source | Elena | 5 | 6 | not offered (credentials stay in the UI) |
| T10 | Weekly brief for the CIO | Elena | 2 (Overview + Compliance) | 3 | 1 prompt, ≤ 4 tool calls |

## Test data

The Lab emulator's scenarios (see [Lab and demo](lab-and-demo.md)) give each task a reproducible starting state on top of the real installation:

| Scenario | Starting state | Exercises |
|---|---|---|
| `fresh-install` | Defaults of `appsettings.json`, seeded admin, Swagger on | T1, T2, T10 |
| `post-deploy-regression` | Hardened installation where a deployment turned MFA off and opened Swagger | T1, T6, T3 |
| `advisory-published` | A Virto advisory for an installed Catalog version | T2, T7 |
| `stale-integrations` | Old and unused API keys, an OAuth app with Administrator rights | T2, T3, T4, T5 |
| `agents-unchecked` | MCP tools that change data without approval, self-registration open | T2, T3 |
| `audit-week` | Hardened installation, three accepted risks, two expired | T5, T8, T10 |

Each scenario is a fact overlay: it changes what the module sees, never the platform's real settings.

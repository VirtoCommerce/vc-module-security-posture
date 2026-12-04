# REST API and events

Base route: `api/security-posture`. Every endpoint needs a signed-in user and the permission shown. The Swagger UI of the installation (`/docs`) lists the models under `VirtoCommerce.SecurityPosture`.

Errors from a business rule (for example "another person must approve it") return `400` with `{ "message": "..." }`. A missing object returns `404`.

## Overview

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/summary` | `read` | Score, trend, open findings by severity, top actions, what waits for approval, framework coverage |
| `GET` | `/coverage` | `read` | Coverage per framework and requirement |

## Assessments

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `POST` | `/assessments` | `assess` | Run an assessment now (trigger `manual`); returns it without per-check results |
| `GET` | `/assessments?skip=&take=` | `read` | Stored assessments, newest first (`take` 1–100) |
| `GET` | `/assessments/{id}` | `read` | One assessment with every check result |
| `GET` | `/assessments/compare?from=&to=` | `read` | What started failing and what passes since; defaults to the last two |

## Findings

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `POST` | `/findings/search` | `read` | Search by states, severities, categories, control, owner, asset type, framework, open only, past due, keyword; `take` up to 200 |
| `GET` | `/findings/{id}` | `read` | Finding with control, history, change requests, risk acceptances, advisories |
| `POST` | `/findings/{id}/assign` | `remediate` | Set owner and due date |
| `POST` | `/findings/{id}/false-positive` | `approve` | Mark an open finding as false positive with a comment. The due date becomes a review date 180 days ahead; an assessment after it reopens the finding (event `FalsePositiveExpired`) when the check still fails |
| `POST` | `/findings/{id}/reopen` | `remediate` | Open again with a new SLA due date. Reopening a `RiskAccepted` finding revokes its risk acceptance |
| `GET` | `/findings/{id}/fix-preview` | `read` | What the automatic fix would change: target, before, after, blast radius, risk. Only for an `Open`, `InProgress` or `Regressed` finding; never for an imported one |
| `POST` | `/findings/import` | `manage` | Import findings from another tool (for example a penetration test). Imported findings have no automatic fix; a `controlId` that matches an active control is stored as `IMPORTED:<controlId>` |

## Changes (fixes)

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `POST` | `/changes` | `remediate` | Request the automatic fix of a finding (`findingId`, `reason`). Returns the pending request if one exists. Same finding rules as `fix-preview`. Numbers (`CR-0001`) continue from the highest one given |
| `POST` | `/changes/search` | `read` | Change requests by state or finding; `take` up to 200 |
| `GET` | `/changes/{id}` | `read` | One change request |
| `POST` | `/changes/{id}/approve` | `approve` | Approve, apply and verify. Not by the requester. If the verifying assessment fails, the change stays `Applied` and the next assessment verifies it |
| `POST` | `/changes/{id}/reject` | `approve` | Reject with a comment |
| `POST` | `/changes/{id}/rollback` | `approve` | Restore the previous value of an applied change. Refused when the target no longer holds the value the change set (the setting was changed, the key activated, the user unlocked) |

States: `PendingApproval`, `Approved`, `Applied`, `Verified`, `Failed`, `Rejected`, `RolledBack`, `Expired` (pending for more than 7 days).

## Risk acceptances

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `POST` | `/risk-acceptances` | `accept-risk` | Request (`findingId`, `reason`, `compensatingControl`, `expiresDate` within 90 days) |
| `POST` | `/risk-acceptances/search` | `read` | By state, finding, or approved ones expiring within N days; `take` up to 200 |
| `POST` | `/risk-acceptances/{id}/approve` | `approve` | Approve; the finding becomes `RiskAccepted`. Not by the requester |
| `POST` | `/risk-acceptances/{id}/reject` | `approve` | Reject |
| `POST` | `/risk-acceptances/{id}/revoke` | `accept-risk` | Revoke; the finding opens again |

## Rules and sources

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/controls` | `read` | Controls of the active packs |
| `GET` | `/sources` | `read` | Rule and advisory sources (tokens are never returned) |
| `POST` | `/sources` | `manage` | Create or update a source |
| `DELETE` | `/sources/{id}` | `manage` | Delete a source with its pack versions and advisories |
| `POST` | `/sources/{id}/check` | `manage` | Read the source now |
| `GET` | `/packs` | `read` | Pack versions: staged first, then active, then the rest (200 newest) |
| `GET` | `/packs/{id}` | `read` | One pack version with its content and diff |
| `POST` | `/packs/{id}/activate` | `manage` | Activate a staged or superseded version, then assess |
| `POST` | `/packs/{id}/dismiss` | `manage` | Dismiss a staged version with a comment |
| `POST` | `/rules/custom` | `manage` | Save a `CUSTOM-` rule as a new staged version of `custom-rules` |
| `POST` | `/rules/test` | `read` | Test a CEL expression (`cel`, `asset`) on the current facts |
| `GET` | `/facts` | `read` | The current fact snapshot |
| `GET` | `/advisories` | `read` | Stored advisories (500, by severity) |

## Evidence

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/evidence` | `evidence` | Evidence packs (100 newest) |
| `POST` | `/evidence` | `evidence` | Create a pack (`framework`, `from`, `to`; default the last 90 days). The same content returns the existing pack |
| `GET` | `/evidence/{id}/export?format=` | `evidence` | Download as `json` (default), `oscal` (OSCAL 1.1.2 assessment results) or `sarif` (SARIF 2.1.0, open findings) |

Each pack stores the SHA-256 of its content and the hash of the previous pack, so the packs form a hash chain. Lab scenario findings are never included.

## Security Guard

Base route `api/security-posture/guard`; see [Security Guard](security-guard.md).

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/guard/status` | `read` | Level, lockdown end, break-glass accounts, trusted clients, permit minutes, active guard rules, pending requests, the waiting level request, custom mode and its actions, the waiting custom request, counts of the last 7 days by action and by rule |
| `PUT` | `/guard/level` | `manage` | Raise the level at once, or ask to lower it (`level`, `comment`, `hours` for lockdown). Lowering waits for another person's approval; a break-glass account may leave lockdown alone. Lockdown is refused without a break-glass account |
| `PUT` | `/guard/custom` | `manage` | Custom mode on or off and the action per rule (`enabled`, `actions` of `ruleId` + `Notify`/`RequireApproval`/`Block`, `comment`). Applies at once unless a rule gets weaker; then it waits for another person's approval |
| `POST` | `/guard/events/search` | `read` | Audit trail by keyword, actions, operation, since; newest first, `take` up to 200 |
| `POST` | `/guard/requests/search` | `read` | Guard requests by states and requester; newest first, `take` up to 200 |
| `GET` | `/guard/requests/{id}` | `read` | One guard request |
| `POST` | `/guard/requests/{id}/approve` | `approve` | Approve (`comment`). Not by the requester. An operation request becomes a one-time permit for `PermitMinutes`; a level request applies the level |
| `POST` | `/guard/requests/{id}/reject` | `approve` | Reject (`comment`). Not by the requester |
| `GET` | `/guard/rules` | `read` | Active guard rules: the built-in `vc-guard` pack plus the `guards:` of active rule packs |
| `POST` | `/guard/sessions/revoke` | `manage` | Sign out every backoffice user except the break-glass accounts (new security stamp); returns `{ "count": n }` |

Request numbers (`GR-0001`) continue from the highest one given. States: `Pending` (expires after 7 days), `Approved`, `Rejected`, `Used`, `Expired`.

## Profile

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/profile` | `read` | The default profile |
| `PUT` | `/profile` | `manage` | Save overrides and days to fix; see [Configuration](configuration.md#profile) |

## Owners

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/owners?keyword=` | `remediate` | Up to 20 back-office users (administrators, Administrator or Manager type) to assign |

## Lab

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| `GET` | `/emulator` | `read` | Whether the emulator is enabled, the active scenario, the scenarios with their tasks and steps |
| `POST` | `/emulator/scenarios/{id}/activate` | `manage` | Start (or restart) a scenario |
| `POST` | `/emulator/deactivate` | `manage` | Stop the scenario |
| `POST` | `/ux/events` | `read` | Record timing events (at most 200 per call) |
| `GET` | `/ux/metrics` | `read` | Clicks and seconds per task, iteration, device and channel, with the budget |
| `DELETE` | `/ux/events?iteration=` | `manage` | Delete timing events of one iteration, or all |

Permissions are abbreviated: `read` means `security-posture:read`, and so on.

## Events

The module publishes these domain events through the platform event bus. The Webhooks module lists them, so they can be sent to a SIEM or a ticketing system.

| Event | Published when | Payload |
|---|---|---|
| `FindingStateChangedEvent` | An assessment opens, resolves or regresses a finding; a finding is assigned, marked false positive or reopened; a risk acceptance is approved | `Finding`, `FromState` (null for a new finding) |
| `AssessmentCompletedEvent` | A stored assessment completes or fails | `Assessment` |
| `ChangeRequestStateChangedEvent` | A fix is requested, approved (applied or failed), rejected or rolled back | `ChangeRequest` |
| `RulePackActivatedEvent` | A rule pack version is activated | `PackVersion` |
| `GuardDecisionEvent` | Security Guard recorded (`Notify`), stopped for approval (`RequireApproval`) or blocked (`Block`) an operation | `Decision`, `GuardEvent` |
| `GuardRequestStateChangedEvent` | A guard request was created, approved, rejected, used or expired | `Request` |

The module handles two platform events: `ObjectSettingChangedEvent` (settings outside `SecurityPosture.*`) and `UserChangedEvent`. Both start an assessment; see [Configuration](configuration.md#the-change-watch).

# Security Guard

Security Posture finds weak settings after the fact. Security Guard checks risky security operations **before they run** —
making a customer an administrator, adding permissions to a role, creating an API key for an administrator, installing a
module — and, depending on the mode, records them or lets them through only for operators.

Contracts: `src/VirtoCommerce.SecurityPosture.Core/Models/Guard.cs`, `src/VirtoCommerce.SecurityPosture.Core/Services/IGuardService.cs`.
Design: [specs/security-guard-modes.md](specs/security-guard-modes.md).

## Modes

| Mode | Behaviour | For |
|---|---|---|
| Off | Nothing is checked or recorded. | local development, troubleshooting |
| Observe (default) | Every risky operation is recorded; nothing is stopped. A new installation starts here, so the integrator can set it up. | Development, the first week on Production |
| Protect | A risky operation goes through only for a permanent operator, a temporary operator or a trusted integration; sign-in and the security API are rate limited. | Production |

- Raising the mode (Off → Observe → Protect) applies at once; Observe → Off too. Protect is refused while nobody but the caller can approve (no approver role holder and no other administrator).
- Outside Protect the status shows who made the changes of the last 7 days that Protect would have stopped (`wouldStopLastWeek`, `wouldStopBy`), so the right people become temporary operators first (or permanent ones, in the server configuration).
- Leaving Protect is a request (kind `level`) that another person with `security-posture:approve` approves.
- The mode changes only through the Guard screen or `PUT api/security-posture/guard/mode`; the platform settings API refuses it, so the four-eyes rule holds.
- The other guard settings (trusted clients, limits) can be changed in Settings; in Protect each change needs an operator (VC-GUARD-014).

## Operators (Protect)

In Protect a risky change goes through only for an operator or a trusted integration. Anyone else gets **Block** (403) with a message that points to Admin Shell › Security › Security Guard. No request is created by the refusal.

**Permanent operators** are the people who always make security changes (one or two administrators). They come from the server configuration, not from the screen:

```json
"SecurityPosture": { "Guard": { "Operators": ["admin"] } }
```

The key is `SecurityPosture:Guard:Operators`: an array in `appsettings.json`, a comma-separated string, or environment variables (`SecurityPosture__Guard__Operators__0=admin`). The Guard screen shows them read-only. Changing them needs access to the server and a restart, so nobody can add themselves through the platform. A permanent operator makes risky changes at any time; each is recorded as Allow with reason `permanent operator`.

**Temporary operators** are Backoffice users who get operator rights for 1–24 hours (1 h, 4 h or 1 day on the screen). This is what "access" means in the API (`POST access`).

- Any Backoffice user can be one. Customers are refused (400 "X is not a Backoffice user."), and so is a permanent operator.
- A security officer (`security-posture:manage` or `:approve`) makes other people temporary operators: active at once.
- For yourself it is a request (kind `access`) that another person approves; the requester and the people in the request can't approve it. The rights start at the approval and last their hours. Asking again replaces your own earlier pending request.
- **Emergency access**: only for yourself, 1 hour, active at once, without a second person, and only for security officers (`manage` or `approve`). It is recorded with severity high.
- **Revoke** (`manage`) ends the rights early. A requester can **withdraw** a pending request of their own. **Emergency stop** ends every temporary operator, rejects every access request and signs out every Backoffice user but the caller.
- A change made as a temporary operator is recorded as Allow with reason `access GR-0012` (or `emergency access GR-0013`).

**Trusted clients** (`SecurityPosture.Guard.TrustedClients`, OAuth client ids of integrations such as an ERP sync) are let
through in Protect; an operation that matches a rule is recorded with reason `trusted client`.

Customer accounts created by the storefront (registration) are never guarded.

## The Guard screen

**Admin Shell › Security › Security Guard**, from the top:

1. **Mode**: Off, Observe or Protect. Switching opens a confirmation dialog; the dialog for Protect lists the people who would be blocked and can make them temporary operators.
2. **Last 7 days**: blocked and recorded operations; each tile opens those events. The log answers "an attack or our own team?": each row says the result (blocked, allowed, recorded), what happened and to what, who and on what grounds (permanent operator, access GR-0010, not an operator), the rule's risk and when. Repeats of one person, rule and target within 15 minutes are one row (`Blocked ×3`). Views: **All**, **Blocked**, **Allowed by exception**, **Recorded**. A wide blade shows a table, a narrow one a compact list. A row opens the event's details: the rule's reason, the change, where it came from, the repeats and the request behind it, with **Give access for a time** for a blocked person and **All events of** that person.
3. **What needs you**: shown only when something needs a person, such as emergency access or a request waiting for you.
4. **Operators**: permanent ones read-only, with a folded **How to change them** hint; temporary ones with **Revoke**; **Add a temporary operator**.
5. **What Security Guard watches**: each rule labelled **Only operators** or **Only recorded** for Protect.

The Security posture home shows Security Guard alerts in **What needs you** (emergency access, changes stopped in the last 7 days, temporary operators now) and the mode as a chip next to the score.

## Operations and context

Guard rules are CEL expressions over: `op`, `actor`, `client`, `target` (string), `old`, `new` (maps; on create `old` has the
same keys with empty values: "" / false / []).

| Operation (`on:`) | Where it is caught | `old` / `new` keys |
|---|---|---|
| `user.changing` | `POST api/platform/security/users/create`, `PUT api/platform/security/users`, `DELETE api/platform/security/users`, `POST users/{id}/lock|unlock`; after the fact: `UserChangingEvent` | `userName, userType, isAdministrator, roles[], privileged, lockoutEnabled, twoFactorEnabled, email, state` (`Added/Modified/Deleted`); `new.addedRoles[]`, `new.addedPrivilegedRoles[]` |
| `user.password` | `POST api/platform/security/users/{userName}/resetpassword`, `POST users/{userName}/changepassword` by someone else | `userName, userType, isAdministrator, privileged` |
| `role.changing` | `PUT api/platform/security/roles`, `DELETE api/platform/security/roles` | `name, permissions[], state`; `new.addedPrivilegedPermissions[]` |
| `apikey.saving` | `POST/PUT api/platform/security/users/apikeys`, `POST users/apikeys/{keyId}/regenerate` | `userName, isActive, ownerPrivileged` |
| `oauthapp.saving` | `POST api/platform/oauthapps` | `clientId, grantTypes[], redirectUris[], requirePkce`; `new.addedRedirectUris[]` |
| `module.changing` | `POST api/platform/modules/install`, `install/v2`, `update`, `update/v2`, `uninstall` | `modules[]` (ids), `action` |
| `setting.saving` | `POST api/platform/settings`, `POST api/platform/settings/v2/global/values` | `names[]`, `securityNames[]` (security settings), `guardNames[]` (the guard's own) |
| `user.impersonating` | `POST /connect/token` with `grant_type=impersonate` | `userName, userType, isAdministrator, privileged` (the impersonated user) |
| `user.signin` | `POST /connect/token` with `grant_type=password`, `POST api/platform/security/login` | rate limits only; no rules |

**Privileged**: a role is privileged when it has a permission starting with `platform:security:`, `platform:module:`,
`platform:setting:update`, `security-posture:manage` or `security-posture:approve`; a user is privileged when it is an
administrator or has a privileged role.

## Built-in rules (`vc-guard` pack)

| Id | Operation | When | In Protect |
|---|---|---|---|
| VC-GUARD-001 | user.changing | a Customer account becomes a backoffice account | needs an operator |
| VC-GUARD-002 | user.changing | the Administrator flag is set | needs an operator |
| VC-GUARD-003 | user.changing | a privileged role is assigned | needs an operator |
| VC-GUARD-004 | role.changing | a privileged permission is added to a role | needs an operator |
| VC-GUARD-005 | user.password | someone sets another user's password | records |
| VC-GUARD-006 | user.changing | two-factor or lockout is turned off for a user | needs an operator |
| VC-GUARD-007 | apikey.saving | an active API key for a privileged user | needs an operator |
| VC-GUARD-008 | oauthapp.saving | an app gets client_credentials (acts as administrator) | needs an operator |
| VC-GUARD-009 | oauthapp.saving | an app gets a new redirect URI | records |
| VC-GUARD-010 | module.changing | a module is installed, updated or removed | needs an operator |
| VC-GUARD-011 | setting.saving | a security setting changes | records |
| VC-GUARD-012 | user.impersonating | sign in on behalf of another user | records |
| VC-GUARD-013 | user.changing | a backoffice user is deleted | records |
| VC-GUARD-014 | setting.saving | the guard's own settings change (trusted clients, limits) | needs an operator |

In Observe every rule records. A rule that "needs an operator" stops a change in Protect unless a permanent operator, a temporary operator or a trusted client makes it.

The rules live in `rules/packs/vc-guard.yaml` (built into the module as `Data/Rules/vc-guard.yaml`) under `guards:`; each has
`on`, `when` (CEL) and `protect` (`access`, the default, meaning an operator is needed, or `notify`). The first matching rule, by id, decides. Active rule
packs may add `guards:` of their own; a rule with the id of a built-in rule replaces it, but only Virto's own sources may
define `VC-` rules. A rule that doesn't compile or fails on the context doesn't apply (and is logged).

What is recorded: every decision except a plain Allow (no rule matched), i.e. Notify, Block, and Allow with a
reason (`trusted client`, `permanent operator`, `access …`). Operations detected after the fact are recorded as Notify and never create a request.
The guard's own changes are recorded as operations `guard.mode` and `guard.access`.

Integrators: `GuardDecisionEvent` is published for Notify and Block, `GuardRequestStateChangedEvent` for
every request state change.

## Stopped response

A guarded operation that Protect blocks returns **403** with `application/problem+json`:

```json
{
  "type": "https://docs.virtocommerce.org/security-posture/guard",
  "title": "Stopped by Security Guard",
  "status": 403,
  "detail": "Make elena.novak an Administrator: Security Guard is in Protect mode and you are not an operator. To become a temporary operator, open Admin Shell › Security › Security Guard (/apps/admin-shell/#/security-guard); repeat the change after that.",
  "message": "(same as detail, for clients that read `message`)",
  "action": "Block",
  "rule": "VC-GUARD-002",
  "mode": "Protect"
}
```

Rate-limited requests (Protect) return **429** with `Retry-After`.

## REST API (`api/security-posture/guard`)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `status` | read | mode, permanent operators (`operators`), temporary operators (`activeAccess`), trusted clients, rules, pending requests, last 7 days (`wouldStopLastWeek`, `wouldStopBy` with `canBeOperator`); MCP tool `guard_status` returns the same |
| PUT | `mode` | manage | raise at once (200) / ask to leave Protect (`GuardModeRequest`): 202, `pendingModeRequest` and a `Location` header of the request |
| POST | `access` | read (for yourself); manage or approve for others | make a temporary operator or ask to become one (`GuardAccessRequest`: `users`, `hours`, `reason`, `emergency`) |
| POST | `access/{id}/revoke` | manage | end a temporary operator's rights early |
| POST | `emergency` | manage | end every temporary operator, reject access requests, sign out backoffice users but the caller (`GuardEmergencyResult`) |
| POST | `events/search` | read | audit trail (`GuardEventSearchCriteria` → `GuardEventSearchResult`) |
| GET | `events/{id}` | read | one event, for its details (`GuardEvent`; 404 when there is none) |
| POST | `requests/search` | read | requests (`GuardRequestSearchCriteria` → `GuardRequestSearchResult`) |
| GET | `requests/{id}` | read | one request |
| POST | `requests/{id}/approve` | approve | another person approves (`GuardDecisionRequest`) |
| POST | `requests/{id}/reject` | approve | reject |
| POST | `requests/{id}/withdraw` | read (the requester) | take back your own pending request |
| GET | `rules` | read | active guard rules |

## Settings (`Security Posture|Guard`)

| Setting | Default | Meaning |
|---|---|---|
| `SecurityPosture.Guard.Mode` | Observe | `Off`, `Observe` or `Protect` (changed through the Guard screen or API only) |
| `SecurityPosture.Guard.TrustedClients` | "" | comma-separated OAuth client ids |
| `SecurityPosture.Guard.SignInPerMinute` | 10 | Protect: failed sign-ins per minute per IP address and user name (ten times that per IP address over all names) |
| `SecurityPosture.Guard.SecurityApiPerMinute` | 60 | Protect: changes to users, roles, keys, apps per user per minute |

## When the guard can't check a change

If the guard can't read what it needs (the database doesn't answer, the evaluation fails), Protect refuses the change with
503 and the title "Security Guard couldn't check this change": nothing risky runs unchecked. Observe and Off let it run,
and a user change is then recorded after the fact like any other change that bypassed the API. The error is in the log.

## Limits

- Changes that don't go through these platform endpoints (other modules writing users directly, xAPI) are recorded after the fact from `UserChangingEvent` but not stopped.
- Rate limits count per platform instance; several instances behind a load balancer multiply them — use the gateway's limits there.
- Permanent operators change only in the server configuration and need a restart.
- Emails: blocks, emergency access, requests waiting for an approver and the digests, see [Security emails](notifications.md). Temporary access given at once by a security officer isn't emailed.

# Security Guard

Security Posture finds weak settings after the fact. Security Guard checks risky security operations **before they run** —
making a customer an administrator, adding permissions to a role, creating an API key for an administrator, installing a
module — and, depending on the mode, records them or lets them through only for operators with access.

Contracts: `src/VirtoCommerce.SecurityPosture.Core/Models/Guard.cs`, `src/VirtoCommerce.SecurityPosture.Core/Services/IGuardService.cs`.
Design: [specs/security-guard-modes.md](specs/security-guard-modes.md).

## Modes

| Mode | Behaviour | For |
|---|---|---|
| Off | Nothing is checked or recorded. | local development, troubleshooting |
| Observe (default) | Every risky operation is recorded; nothing is stopped. A new installation starts here, so the integrator can set it up. | Development, the first week on Production |
| Protect | A risky operation goes through only for an operator with active access; sign-in and the security API are rate limited. | Production |

- Raising the mode (Off → Observe → Protect) applies at once; Observe → Off too. Protect is refused while nobody but the caller can approve (no approver role holder and no other administrator).
- Outside Protect the status shows who made the changes of the last 7 days that Protect would have stopped (`wouldStopLastWeek`, `wouldStopBy`), so the right people become operators first.
- Leaving Protect is a request (kind `level`) that another person with `security-posture:approve` approves.
- The mode and the operators change only through the Guard API; the platform settings API refuses them, so the four-eyes rule holds.
- The other guard settings (trusted clients, limits) can be changed in Settings; in Protect each change needs access to `settings` (VC-GUARD-014).

## Operators and access (Protect)

**Operators** (`SecurityPosture.Guard.Operators`) are the people who may make risky changes at all. Only an operator can get
access; anyone else gets **Block**.

- Outside Protect, operators are added at once. In Protect adding is always a request (kind `operators`) another person approves, even when the list is empty; the people being added can't approve it.
- Removing an operator applies at once and takes them out of every access (access left with nobody is revoked).

**Access** lets operators make every risky change until it ends (1, 4 or 24 hours on the screen; 1–24 through the API).

- A security officer (`security-posture:manage` or `:approve`) gives access to other operators: active at once.
- An operator asks for access for themself: a request (kind `access`) another person approves; the people in it can't approve it. Access starts at the approval and lasts its hours.
- An operator without access who tries a guarded change gets **RequireApproval** with the number of an access request (1 hour, one per person, reused while it waits).
- **Emergency access**: an operator opens access for themself alone, for at most 1 hour, without a second person. It is recorded with severity high.
- **Revoke** ends an access early. A requester can **withdraw** a pending request of their own. Asking for access for yourself replaces your own pending requests it covers. **Emergency stop** revokes every access, rejects every access request and signs out every backoffice user but the caller.
- A change made under access is recorded as Allow with reason `access GR-0012` (or `emergency access GR-0013`).

**Trusted clients** (`SecurityPosture.Guard.TrustedClients`, OAuth client ids of integrations such as an ERP sync) are let
through in Protect; an operation that matches a rule is recorded with reason `trusted client`.

Customer accounts created by the storefront (registration) are never guarded.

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
| VC-GUARD-001 | user.changing | a Customer account becomes a backoffice account | needs access |
| VC-GUARD-002 | user.changing | the Administrator flag is set | needs access |
| VC-GUARD-003 | user.changing | a privileged role is assigned | needs access |
| VC-GUARD-004 | role.changing | a privileged permission is added to a role | needs access |
| VC-GUARD-005 | user.password | someone sets another user's password | records |
| VC-GUARD-006 | user.changing | two-factor or lockout is turned off for a user | needs access |
| VC-GUARD-007 | apikey.saving | an active API key for a privileged user | needs access |
| VC-GUARD-008 | oauthapp.saving | an app gets client_credentials (acts as administrator) | needs access |
| VC-GUARD-009 | oauthapp.saving | an app gets a new redirect URI | records |
| VC-GUARD-010 | module.changing | a module is installed, updated or removed | needs access |
| VC-GUARD-011 | setting.saving | a security setting changes | records |
| VC-GUARD-012 | user.impersonating | sign in on behalf of another user | records |
| VC-GUARD-013 | user.changing | a backoffice user is deleted | records |
| VC-GUARD-014 | setting.saving | the guard's own settings change (trusted clients, limits) | needs access |

In Observe every rule records.

The rules live in `rules/packs/vc-guard.yaml` (built into the module as `Data/Rules/vc-guard.yaml`) under `guards:`; each has
`on`, `when` (CEL) and `protect` (`access`, the default, or `notify`). The first matching rule, by id, decides. Active rule
packs may add `guards:` of their own; a rule with the id of a built-in rule replaces it, but only Virto's own sources may
define `VC-` rules. A rule that doesn't compile or fails on the context doesn't apply (and is logged).

What is recorded: every decision except a plain Allow (no rule matched), i.e. Notify, RequireApproval, Block, and Allow with a
reason (`trusted client`, `access …`). Operations detected after the fact are recorded as Notify and never create a request.
The guard's own changes are recorded as operations `guard.mode`, `guard.operators` and `guard.access`.

Integrators: `GuardDecisionEvent` is published for Notify, RequireApproval and Block, `GuardRequestStateChangedEvent` for
every request state change.

## Stopped response

A guarded operation that waits for access or is blocked returns **403** with `application/problem+json`:

```json
{
  "type": "https://docs.virtocommerce.org/security-posture/guard",
  "title": "Stopped by Security Guard",
  "status": 403,
  "detail": "Make elena.novak an Administrator: Security Guard is in Protect mode and you have no access to users and roles. Request GR-0007 for access waits for another person in Admin Shell › Security › Approvals (/apps/admin-shell/#/security-approvals); repeat the change after it is approved. In an emergency, open access for yourself for an hour in Admin Shell › Security › Security Guard (/apps/admin-shell/#/security-guard).",
  "message": "(same as detail, for clients that read `message`)",
  "action": "RequireApproval",
  "rule": "VC-GUARD-002",
  "requestId": "…",
  "requestNumber": "GR-0007",
  "mode": "Protect"
}
```

Rate-limited requests (Protect) return **429** with `Retry-After`.

## REST API (`api/security-posture/guard`)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `status` | read | mode, operators, active access, trusted clients, rules, pending requests, last 7 days; MCP tool `guard_status` returns the same |
| PUT | `mode` | manage | raise at once / ask to leave Protect (`GuardModeRequest`) |
| PUT | `operators` | manage | remove at once / add (`GuardOperatorsRequest`); later additions wait for approval |
| POST | `access` | read (an operator for themself); manage or approve for others | give or ask for access (`GuardAccessRequest`) |
| POST | `access/{id}/revoke` | manage | end an access early |
| POST | `emergency` | manage | revoke every access, reject access requests, sign out backoffice users but the caller (`GuardEmergencyResult`) |
| POST | `events/search` | read | audit trail (`GuardEventSearchCriteria` → `GuardEventSearchResult`) |
| POST | `requests/search` | read | requests (`GuardRequestSearchCriteria` → `GuardRequestSearchResult`) |
| GET | `requests/{id}` | read | one request |
| POST | `requests/{id}/approve` | approve | another person approves (`GuardDecisionRequest`) |
| POST | `requests/{id}/reject` | approve | reject |
| POST | `requests/{id}/withdraw` | read (the requester) | take back your own pending request |
| GET | `rules` | read | active guard rules |

## Settings (`Security Posture|Guard`)

| Setting | Default | Meaning |
|---|---|---|
| `SecurityPosture.Guard.Mode` | Observe | `Off`, `Observe` or `Protect` (changed through the Guard API only) |
| `SecurityPosture.Guard.Operators` | "" | comma-separated user names (changed through the Guard API only) |
| `SecurityPosture.Guard.TrustedClients` | "" | comma-separated OAuth client ids |
| `SecurityPosture.Guard.SignInPerMinute` | 10 | Protect: sign-in attempts per IP per minute |
| `SecurityPosture.Guard.SecurityApiPerMinute` | 60 | Protect: changes to users, roles, keys, apps per user per minute |

## Limits

- Changes that don't go through these platform endpoints (other modules writing users directly, xAPI) are recorded after the fact from `UserChangingEvent` but not stopped.
- Rate limits count per platform instance; several instances behind a load balancer multiply them — use the gateway's limits there.
- Notifications about access and emergency access aren't sent yet.

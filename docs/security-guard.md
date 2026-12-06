# Security Guard

Security Posture finds weak settings after the fact. Security Guard checks risky security operations **before they run** —
making a customer an administrator, adding permissions to a role, creating an API key for an administrator, installing a
module — and, depending on the guard level, records them, sends them to a second person for approval, or blocks them.

Contracts: `src/VirtoCommerce.SecurityPosture.Core/Models/Guard.cs`, `src/VirtoCommerce.SecurityPosture.Core/Services/IGuardService.cs`.

## Levels

| Level | Name | Behaviour |
|---|---|---|
| 0 | Observe (default) | Every guarded operation is recorded; nothing is blocked. A new installation starts here, so the integrator can set it up; turn Guarded on when break-glass accounts, approvers and trusted clients are named. |
| 1 | Guarded | Privilege escalations (rules with `RequireApproval` at level 1) wait for a second person; the rest is recorded. |
| 2 | Strict | Level 1, plus the rules' level-2 actions (most risky operations need approval) and rate limits on sign-in and on the security API. |
| 3 | Lockdown | Every guarded operation is blocked and password sign-in works only for break-glass accounts. Ends on its own after `LockdownHours` (or the hours given when it starts); the level then goes back to 2 Strict. |

- Raising the level: one person with `security-posture:manage`, at once.
- Lowering the level: a second person with `security-posture:approve` approves the request; a break-glass account may leave lockdown alone.
- Lockdown can't start without at least one break-glass account (otherwise nobody could sign in).
- The guard level (and the lockdown end) changes only through the Guard API, so lowering it keeps the four-eyes rule; the platform settings API refuses them.
- The other guard settings (break-glass accounts, trusted clients, limits) can be changed in Settings, but each change needs a second person (VC-GUARD-014). The only exception is naming the first break-glass account while there is none: it is recorded (VC-GUARD-015), because before it nobody could approve anything in an emergency.

## Custom rules

Custom is a mode next to the levels: the operator chooses what each rule does (Record, Approval or Block); a rule not chosen does what it does at Guarded. The rest of the guard works as at Guarded: no rate limits, no lockdown.

- Turning custom on, or changing a rule's action, applies at once when no rule gets weaker. When any rule gets weaker (Block → Approval → Record), or custom is turned on from Strict or Lockdown (that drops the rate limits), the change becomes a request (kind `custom`) for a second person; the request shows each rule's action before and after.
- Choosing a level while custom is on ends custom mode. When the level makes any rule weaker than custom made it, that is a request too; Lockdown is always at once.
- `Allow` can't be chosen: a guarded operation is always at least recorded.
- Custom mode and the actions are guard state: like the level, they change only through the Guard API (`PUT custom`), never through the platform settings API.

## Who is let through

- **Break-glass accounts** (`SecurityPosture.Guard.BreakGlassUsers`): always allowed, every use recorded with reason `break-glass` (their sign-in only during lockdown).
- **Trusted clients** (`SecurityPosture.Guard.TrustedClients`, OAuth client ids of integrations such as ERP sync): allowed below lockdown; an operation that matches a rule is recorded with reason `trusted client`.
- **Permits**: an approved request lets its requester repeat exactly that operation (same actor, operation, target and new state) once, within `PermitMinutes`. The match is a SHA-256 fingerprint of actor, operation, target and the new state as JSON with sorted keys. A pending request expires after 7 days; repeating the operation while it waits reuses it.
- Customer accounts created by the storefront (registration) are never guarded.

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
| `setting.saving` | `POST api/platform/settings`, `POST api/platform/settings/v2/global/values` | `names[]`, `securityNames[]` (names matching the security setting list) |
| `user.impersonating` | `POST /connect/token` with `grant_type=impersonate` | `userName, userType, isAdministrator, privileged` (the impersonated user) |
| `user.signin` | `POST /connect/token` with `grant_type=password`, `POST api/platform/security/login` | `userName` (lockdown and rate limits only; no rules) |

**Privileged**: a role is privileged when it has a permission starting with `platform:security:`, `platform:module:`,
`platform:setting:update`, `security-posture:manage` or `security-posture:approve`; a user is privileged when it is an
administrator or has a privileged role.

## Built-in rules (`vc-guard` pack)

| Id | Operation | When | L0 | L1 | L2 | L3 |
|---|---|---|---|---|---|---|
| VC-GUARD-001 | user.changing | a Customer account becomes a backoffice account | Notify | Approval | Approval | Block |
| VC-GUARD-002 | user.changing | the Administrator flag is set | Notify | Approval | Approval | Block |
| VC-GUARD-003 | user.changing | a privileged role is assigned | Notify | Approval | Approval | Block |
| VC-GUARD-004 | role.changing | a privileged permission is added to a role | Notify | Approval | Approval | Block |
| VC-GUARD-005 | user.password | someone sets another user's password | Notify | Notify | Approval | Block |
| VC-GUARD-006 | user.changing | two-factor or lockout is turned off for a user | Notify | Approval | Approval | Block |
| VC-GUARD-007 | apikey.saving | an active API key for a privileged user | Notify | Approval | Approval | Block |
| VC-GUARD-008 | oauthapp.saving | an app gets client_credentials (acts as administrator) | Notify | Approval | Approval | Block |
| VC-GUARD-009 | oauthapp.saving | an app gets a new redirect URI | Notify | Notify | Approval | Block |
| VC-GUARD-010 | module.changing | a module is installed, updated or removed | Notify | Approval | Approval | Block |
| VC-GUARD-011 | setting.saving | a security setting changes | Notify | Notify | Approval | Block |
| VC-GUARD-012 | user.impersonating | sign in on behalf of another user | Notify | Notify | Approval | Block |
| VC-GUARD-013 | user.changing | a backoffice user is deleted | Notify | Notify | Approval | Block |
| VC-GUARD-014 | setting.saving | the guard's own settings change (break-glass, trusted clients, limits) | Notify | Approval | Approval | Block |
| VC-GUARD-015 | setting.saving | the first break-glass account is named | Notify | Notify | Notify | Block |

In lockdown every guarded operation is blocked, matching a rule or not, except for break-glass accounts.

The rules live in `rules/packs/vc-guard.yaml` (built into the module as `Data/Rules/vc-guard.yaml`) under `guards:`; each has
`on`, `when` (CEL) and `actions` (`"0"`..`"3"`; a missing level falls back to the nearest lower level, then Notify). The first
matching rule, by id, decides. Active rule packs may add `guards:` of their own; a rule with the id of a built-in rule replaces
it, but only Virto's own sources may define `VC-` rules. A rule that doesn't compile or fails on the context doesn't apply
(and is logged).

What is recorded: every decision except a plain Allow (no rule matched), i.e. Notify, RequireApproval, Block, and Allow with a
reason (`break-glass`, `trusted client`, `permit`). Sign-in is recorded only when it is blocked, or for break-glass accounts
in lockdown. Operations detected after the fact are recorded as Notify and never create a request. Level changes are recorded
as operation `guard.level`.

Integrators: `GuardDecisionEvent` is published for Notify, RequireApproval and Block, `GuardRequestStateChangedEvent` for
every request state change.

## Blocked response

A guarded operation that waits for approval or is blocked returns **403** with `application/problem+json`:

```json
{
  "type": "https://docs.virtocommerce.org/security-posture/guard",
  "title": "Stopped by Security Guard",
  "status": 403,
  "detail": "Make elena.novak an Administrator: this needs a second person's approval. Request GR-0007 is waiting in Security › Approvals; repeat the change after it is approved.",
  "message": "(same as detail, for clients that read `message`)",
  "action": "RequireApproval",
  "rule": "VC-GUARD-002",
  "requestId": "…",
  "requestNumber": "GR-0007",
  "level": 1
}
```

Rate-limited requests (level 2 and 3) return **429** with `Retry-After`.

## REST API (`api/security-posture/guard`)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `status` | read | level, lockdown end, break-glass, trusted clients, rules, pending count, last 7 days; MCP tool `guard_status` returns the same |
| PUT | `level` | manage | raise at once / ask to lower (`GuardLevelRequest`) |
| PUT | `custom` | manage | custom mode on/off and the action per rule (`GuardCustomRequest`); weakening a rule waits for approval |
| POST | `events/search` | read | audit trail (`GuardEventSearchCriteria` → `GuardEventSearchResult`) |
| POST | `requests/search` | read | requests (`GuardRequestSearchCriteria` → `GuardRequestSearchResult`) |
| GET | `requests/{id}` | read | one request |
| POST | `requests/{id}/approve` | approve | another person approves (`GuardDecisionRequest`) |
| POST | `requests/{id}/reject` | approve | reject |
| GET | `rules` | read | active guard rules |
| POST | `sessions/revoke` | manage | sign out every backoffice user except break-glass accounts (security stamp) — for lockdown |

## Settings (`Security Posture|Guard`)

| Setting | Default | Meaning |
|---|---|---|
| `SecurityPosture.Guard.Level` | 0 | current level (changed through the Guard API only) |
| `SecurityPosture.Guard.BreakGlassUsers` | "" | comma-separated user names |
| `SecurityPosture.Guard.TrustedClients` | "" | comma-separated OAuth client ids |
| `SecurityPosture.Guard.PermitMinutes` | 30 | how long an approved request may be used |
| `SecurityPosture.Guard.LockdownHours` | 24 | lockdown ends on its own after this |
| `SecurityPosture.Guard.LockdownUntil` | — | internal |
| `SecurityPosture.Guard.CustomMode` | false | internal: custom mode is on (Guard API only) |
| `SecurityPosture.Guard.CustomActions` | "" | internal: `RULE-ID=Action` pairs separated by `;` (Guard API only) |
| `SecurityPosture.Guard.SignInPerMinute` | 10 | level 2+: sign-in attempts per IP per minute |
| `SecurityPosture.Guard.SecurityApiPerMinute` | 60 | level 2+: changes to users, roles, keys, apps per user per minute |

## Limits

- Changes that don't go through these platform endpoints (other modules writing users directly, xAPI) are recorded after the fact from `UserChangingEvent` but not stopped.
- Rate limits count per platform instance; several instances behind a load balancer multiply them — use the gateway's limits there.

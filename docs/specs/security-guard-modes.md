# Spec: Security Guard with three modes and operators

Status: implemented on `feat/security-posture-ga` (VCST-7134). Notifications are out of scope for now.

## Why

Security Guard had four levels (Observe, Guarded, Strict, Lockdown), a custom mode with an action per rule, one-time
permits that had to repeat the operation byte for byte, break-glass accounts, trusted clients and rate limits tied to a
level. Customers had to understand all of it to answer one question: is a risky change let through or not.

## Modes

| Mode | Checks | Records | Blocks | For |
|---|---|---|---|---|
| **Off** | no | no | no | local development, troubleshooting |
| **Observe** | yes | yes | no | Development, the first week on Production |
| **Protect** | yes | yes | risky changes by anyone but an operator | Production (recommended) |

* A new installation starts in **Observe**.
* Raising the mode (Off → Observe → Protect) applies at once. Protect is refused while nobody but the caller can
  approve (no approver role holder and no other administrator): temporary operator requests and leaving Protect would have nobody to ask.
* Leaving **Protect** needs another person's approval (a request of kind `level`). Observe → Off applies at once.
* Rate limits of sign-in and of the security API work in **Protect** only.
* An installation in Observe or Off has a finding (control `VC-IAM-011`, high).

## Rules

A guard rule has one action in Protect instead of an action per level:

```yaml
protect: access   # the change needs an operator (default)
protect: notify   # the change is only recorded
```

In Observe every matching rule records (Notify). A rule without `protect` needs an operator. The old `actions` map is
not read any more (no release shipped it).

Built-in rules: 001–004, 006–008, 010, 014 need an operator; 005, 009, 011, 012, 013 record. VC-GUARD-015 (first break-glass)
is gone: break-glass accounts are gone.

## Operators (Protect)

In Protect a risky change (a rule with `protect: access`) goes through only for a permanent operator, a temporary operator
or a trusted integration (`SecurityPosture.Guard.TrustedClients`). Anyone else gets `Block` (403) with a message that points
to Admin Shell › Security › Security Guard, where the person can become a temporary operator. The refusal creates no request.

**Permanent operators** come from the server configuration key `SecurityPosture:Guard:Operators` (an array in
`appsettings.json`, a comma-separated string, or `SecurityPosture__Guard__Operators__0=admin`). They are read-only in the UI;
a change needs access to the server and a restart. There is no platform setting and no API to change them, so no one can add
themselves through the platform and the four-eyes rule has no way around. A change by a permanent operator is recorded as
Allow with reason `permanent operator`.

**Temporary operators** are what "access" is in the API. Any Backoffice user can be one: customers are refused (400 "X is
not a Backoffice user."), and so is a permanent operator. Length: 1, 4 or 24 hours on the screen; 1–24 through the API. It is
stored as a guard request of kind `access` (no new table): `New` holds `users`, `hours`, `emergency`; `ExpiresDate` is when
it ends.

* **For other people**, by a security officer (`security-posture:manage` or `:approve`): active at once.
* **For yourself**: pending until another person approves (not the requester, not a person in the request); approved, it
  runs for its length from the approval. Asking again replaces your own earlier pending request.
* **Emergency access**: only for yourself, 1 hour, with a reason, active at once, only for security officers (`manage` or
  `approve`). It is recorded with severity high and shown on the Guard screen. It replaces break-glass accounts.
* **Revoke**: anyone with `security-posture:manage` ends it early. A requester can **withdraw** a pending request of their own.
* **Emergency stop** (`POST guard/emergency`): ends every temporary operator, rejects pending access requests and signs out
  every backoffice user but the caller. It replaces Lockdown.

A change by a temporary operator is recorded as Allow with reason `access GR-0012`.

Request kinds are `access` and `level` (leaving Protect). Approving an access request starts it for its hours; approving a
mode request applies the mode.

Trusted clients (integrations by OAuth client id) stay as before: let through and recorded.

## Before turning Protect on

Outside Protect the status shows the changes of the last 7 days that Protect would have stopped (a rule that needs
access matched, made by someone who isn't an operator, not through a trusted client), grouped by who made them
(`wouldStopLastWeek`, `wouldStopBy`; each person has `canBeOperator`: a Backoffice user), so the officer makes the right
people temporary operators first. The confirmation dialog for Protect lists them.

## Kept simple in the first version

* Off stays a mode, but the screen leads with Observe and Protect.
* Trusted integrations are a setting (Settings › Security Posture › Guard); the Guard screen only shows how many there are.
* The guard rules are a read-only list "What Security Guard watches" on the Guard screen, not a separate rules screen.
* The demo tour has three Security Guard steps: mode, operators, what needs you.
* Permanent operators are configuration-only: no screen, API or setting edits them. Changing them needs server access and a restart; that is the point, and a screen for them can wait.

## What goes away

Levels 1–3, custom mode and its settings, one-time permits (`PermitMinutes`), break-glass accounts, Lockdown and its
settings, VC-GUARD-015. No data migration: the module has not been released.

## API

| Method | Path | Body | Who |
|---|---|---|---|
| GET | `guard/status` | | read |
| PUT | `guard/mode` | `{ mode: "Off" \| "Observe" \| "Protect", comment }` | manage |
| POST | `guard/access` | `{ users, hours, reason, emergency }` | manage or approve for others; any signed-in user for themself (emergency: manage or approve) |
| POST | `guard/access/{id}/revoke` | `{ comment }` | manage |
| POST | `guard/emergency` | `{ comment }` | manage |
| POST | `guard/requests/{id}/approve`, `/reject` | `{ comment }` | approve (another person) |

`GuardStatus`: `mode`, `operators` (permanent), `activeAccess[]` (temporary operators), `trustedClients`, `pendingRequests`,
`pendingMine`, `pendingModeRequest`, `rules`, `lastWeek`, `lastWeekByRule`, `wouldStopLastWeek`, `wouldStopBy[]`.

## Guard screen

1. **Mode**: Off, Observe and Protect, Protect marked recommended; a pending mode request under them. Switching opens a
   confirmation dialog that describes the mode and its effect; for Protect it lists the people who would be blocked and can
   make them temporary operators.
2. **Last 7 days**: two tiles, blocked and recorded; each opens those events.
3. **What needs you**: shown only when something needs a person (emergency access, stopped changes, requests waiting).
4. **Operators**: **Permanent** (read-only, from configuration) with a folded "How to change them" hint. **Temporary** (who,
   until when, given by, reason, Revoke). **Add a temporary operator**: search a Backoffice user, 1 hour / 4 hours / 1 day,
   reason; an emergency tick for yourself. Emergency stop (Protect only).
5. **What Security Guard watches**: each rule labelled "Only operators" or "Only recorded" for Protect.

## Tests

* Mode: Off decides Allow without a record; Observe records; Protect blocks anyone but an operator.
* Permanent operator: makes risky changes in Protect at any time, recorded with reason `permanent operator`; read from the
  configuration array, the comma-separated string and environment variables.
* Temporary operator: made by another person works at once for every risky change, and only for its users; a self-request
  waits; approved by another person works; expired or revoked stops working; customers and permanent operators are refused;
  emergency is 1 h, self only, security officers only.
* Refusal: anyone else gets Block with the pointer to the Guard screen and no request is created.
* Leaving Protect needs another person; Observe → Off and raising apply at once.
* The mode setting is refused through the settings API; there is no operators setting and no operators endpoint.
* Emergency stop ends temporary operators and rejects pending access requests.
* Rule parsing: `protect`, its default, and an unknown value.

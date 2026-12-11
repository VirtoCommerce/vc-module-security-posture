# Spec: Security Guard with three modes and temporary access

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
| **Protect** | yes | yes | risky changes without access | Production (recommended) |

* A new installation starts in **Observe**.
* Raising the mode (Off → Observe → Protect) applies at once. Protect is refused while nobody but the caller can
  approve (no approver role holder and no other administrator): access and leaving Protect would have nobody to ask.
* Leaving **Protect** needs another person's approval (a request of kind `level`). Observe → Off applies at once.
* Rate limits of sign-in and of the security API work in **Protect** only.
* An installation in Observe or Off has a finding (control `VC-IAM-011`, high).

## Rules

A guard rule has one action in Protect instead of an action per level:

```yaml
protect: access   # the change needs access (default)
protect: notify   # the change is only recorded
```

In Observe every matching rule records (Notify). A rule without `protect` needs access. The old `actions` map is
not read any more (no release shipped it).

Built-in rules: 001–004, 006–008, 010, 014 need access; 005, 009, 011, 012, 013 record. VC-GUARD-015 (first break-glass)
is gone: break-glass accounts are gone.

## Operators and access (Protect)

**Operators** are the people who may make risky changes at all. Only an operator can get access. The list is part of the
guard state: it changes through the Guard API only, never through the settings API.

* Adding an operator applies at once outside Protect (nothing is protected yet, so a second person adds nothing) and
  always needs another person's approval in Protect, even when the list is empty: removing everyone first must not
  open a way around the four-eyes rule.
* Removing an operator applies at once and revokes their access.

**Access** lets operators make every risky change until it expires. There are no groups of changes in the first
version: who, for how long and why is what the second person decides, and every change under access is recorded.

Access has: operators (one or more), length (1, 4 or 24 hours on the screen; 1–24 through the API), reason. It is stored
as a guard request of kind `access` (no new table): `New` holds `users`, `hours`, `emergency`; `ExpiresDate` is when it
ends.

* **Given by another person** (`security-posture:approve` or `:manage`, not one of the operators in it): active at once.
* **Asked for by an operator for themself**: pending until another person approves; approved, it runs for its length
  from the approval.
* **Asked for from a refusal**: an operator without access who tries a guarded change gets `RequireApproval` with the
  number of a pending access request (one pending request per operator, reused). A non-operator gets `Block`: "only operators can make this change".
* **Emergency access**: an operator may open access for themself alone for at most 1 hour, with a reason. It is recorded
  with severity high and shown on the Guard screen. It replaces break-glass accounts.
* **Revoke**: anyone with `security-posture:manage` ends an access early. A requester can **withdraw** any pending
  request of their own.
* Asking for access for yourself replaces your own pending requests it covers (the ones made from refusals).
* **Emergency stop** (`POST guard/emergency`): revokes every access, rejects pending access requests and signs out every
  backoffice user but the caller. It replaces Lockdown.

A change made under access is recorded as Allow with reason `access GR-0012`.

Trusted clients (integrations by OAuth client id) stay as before: let through and recorded.

## Before turning Protect on

Outside Protect the status shows the changes of the last 7 days that Protect would have stopped (a rule that needs
access matched, made by someone who isn't an operator, not through a trusted client), grouped by who made them, so the
officer makes the right people operators first.

## Kept simple in the first version

* Off stays a mode, but the screen leads with Observe and Protect.
* Trusted integrations are a setting (Settings › Security Posture › Guard); the Guard screen only shows how many there are.
* The guard rules are a read-only list "What Security Guard watches" on the Guard screen, not a separate rules screen.
* The demo tour has three Security Guard steps: mode, operators and access, what needs you.

## What goes away

Levels 1–3, custom mode and its settings, one-time permits (`PermitMinutes`), break-glass accounts, Lockdown and its
settings, VC-GUARD-015. No data migration: the module has not been released.

## API

| Method | Path | Body | Who |
|---|---|---|---|
| GET | `guard/status` | | read |
| PUT | `guard/mode` | `{ mode: "Off" \| "Observe" \| "Protect", comment }` | manage |
| PUT | `guard/operators` | `{ add: [userName], remove: [userName], comment }` | manage |
| POST | `guard/access` | `{ users, hours, reason, emergency }` | manage, or an operator for themself |
| POST | `guard/access/{id}/revoke` | `{ comment }` | manage |
| POST | `guard/emergency` | `{ comment }` | manage |
| POST | `guard/requests/{id}/approve`, `/reject` | `{ comment }` | approve (another person) |

`GuardStatus`: `mode`, `operators`, `trustedClients`, `activeAccess[]`, `pendingRequests`, `pendingModeRequest`,
`pendingOperatorRequest`, `rules`, `lastWeek`, `lastWeekByRule`.

## Guard screen

1. Mode at the top: three cards, Protect marked recommended; a pending mode request under them.
2. **Who has access now**: operator, until, given by, reason; Revoke. Buttons: Give access (who, 1 h / 4 h / 1 day, why; emergency is a tick in the same form), Emergency stop (Protect only).
3. **Operators**: list, add, remove; a pending addition shown.
4. Requests waiting, then the audit trail (as before).
5. Rules: each rule with "needs access" or "records" in Protect; the per-level matrix is gone.

## Tests

* Mode: Off decides Allow without a record; Observe records; Protect blocks without access.
* Access: given by another person works at once for every risky change, and only for its operators; self-request waits; approved by
  another person works; expired or revoked access stops working; emergency access ≤ 1 h, self only, operator only.
* Refusal: an operator gets RequireApproval with a reused pending access request; a non-operator gets Block.
* Leaving Protect needs another person; Observe → Off and raising apply at once.
* Operators: added at once outside Protect, always through approval in Protect (even after removing everyone), removal revokes access; the operators setting is refused
  through the settings API.
* Emergency stop revokes access and rejects pending access requests.
* Rule parsing: `protect`, its default, and an unknown value.

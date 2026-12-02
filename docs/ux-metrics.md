# UX metrics

How Security Posture is measured against the click budgets in [persona-and-tasks.md](persona-and-tasks.md), iteration by iteration.

## R1-i0 — design-time baseline (planned paths, not measured)

Clicks counted from the planned UI path of each emulator scenario step (`src/VirtoCommerce.SecurityPosture.Data/Emulator/scenarios.json`) against the desktop budget. MCP is the number of tool calls an agent makes for the same step.

| Scenario | Task | UI clicks | Budget (desktop) | MCP calls | MCP budget |
|---|---|---|---|---|---|
| fresh-install | T1 Is anything new or critical? | 1 | 1 | 1 | ≤ 2 |
| fresh-install | T2 Triage the seeded admin finding and assign it | 3 | 4 | 3 | ≤ 3 |
| fresh-install | T10 Weekly brief for the CIO | 2 | 2 | 3 | ≤ 4 |
| post-deploy-regression | T1 Notice the regression | 1 | 1 | 1 | ≤ 2 |
| post-deploy-regression | T6 What changed, when and who | 3 | 3 | 2 | ≤ 3 |
| post-deploy-regression | T3 Request the MFA fix | 3 | 3 | 1 | ≤ 2 |
| post-deploy-regression | T4 Approve the change (second person) | 3 | 3 | — | UI only (four-eyes) |
| advisory-published | T1 See the new advisory | 1 | 1 | 1 | ≤ 2 |
| advisory-published | T2 Triage it and assign the platform team | 3 | 4 | 3 | ≤ 3 |
| stale-integrations | T2 Triage the API key findings | 3 | 4 | 2 | ≤ 3 |
| stale-integrations | T3 Deactivate the unused key | 3 | 3 | 1 | ≤ 2 |
| stale-integrations | T5 Accept the ERP app risk for 30 days | 4 | 4 | 1 | ≤ 2 |
| agents-unchecked | T2 See which agent risks exist | 3 | 4 | 2 | ≤ 3 |
| audit-week | T8 Export PCI DSS evidence | 3 | 3 | 1 | 1 |
| audit-week | T10 Brief the CIO | 2 | 2 | 2 | ≤ 4 |

All 15 planned steps are within budget; 11 of them use the whole budget, so they have no slack for mistakes. Those are the steps to watch in the measured iterations. The approval step stays UI-only by design.

`EmulatorScenarioTests` checks that every scenario evaluates without errors, shows the problem it was written for, and that only approval steps lack an MCP path.

## Measured iterations

Recorded in the Lab (Security › Lab) with iteration labels `R1-i1`, `R1-i2`, … : clicks, time and errors per task, per device (desktop, 375 px phone) and channel (UI, MCP).

### R1-i1 and R1-i2 (1 Dec 2026, a local test installation (platform 3.1107), scenario post-deploy-regression)

i1 was the visual pass in the Admin Shell at 1440 px, in a narrow blade, at 375 px, light and dark; it found 21 defects, all fixed in the module. i2 repeated the tasks after the fixes. MCP was measured as `elena.novak` through a real sign-in (authorization code, PKCE, `/admin/mcp`).

| Task | Budget desktop / phone | UI clicks (i2) | MCP calls, time |
|---|---|---|---|
| T1 Is anything new or critical? | 1 / 2 | 1, same on phone | 1, 78 ms |
| T2 Triage and assign | 4 / 5 | 3 | 3, 292 ms |
| T3 Request an automatic fix | 3 / 4 | 3 | 1 (not timed) |
| T4 Approve (second person) | 3 / 3 | requester blocked; Tomas approved through the API | UI only |
| T5 Accept a risk | 4 / 5 | 3 + typing | not for Elena's role |
| T6 What changed, when | 3 / 4 | 2 | 2, 185 ms |
| T7 Review a rule update | 4 / 5 | not measured | not run |
| T8 Export PCI DSS evidence | 3 / 4 | 3, no scrolling (i1: 3 + long scroll on a phone) | 1, 148 ms |
| T9 Connect a GitHub repository | 5 / 6 | 4 + typing | not offered |
| T10 Weekly brief | 2 / 3 | 2 | 2, 130 ms |

### R2 (rule updates and the approver) and R3 (agent and demo)

| Task | Budget desktop / phone | UI clicks | Notes |
|---|---|---|---|
| T4 Approve (second person) | 3 / 3 | 3 as `tomas.berg` in his own session | fixed: badges not clearing, accepted risks missing from Recent decisions, expiry shown a day late |
| T7 Review a rule update | 4 / 5 | 2 | fixed: every rule shown as changed, older waiting versions still on offer |

R3 checked the agent path as `elena.novak`: the four prompts answer in 10–31 ms, `activate_rule_pack` with `dryRun` shows the version change, and without it the call waits for an approver (`pending_approval`). No change was needed.

### Second iterations

- R2-i2, the approver at 375 px: Recent decisions now stack as cards (State and Decided by were cut off), and a version that changes no rule says so.
- R3-i2, the five agent tasks after all fixes: all pass, 76–417 ms per task.

### Third iteration (all releases): every screen in dark at 375 px as Tomas, Lab and History on desktop

- Overview: the emulator banner told Tomas to stop the scenario in the Lab he can't open; it now says an administrator can.
- Compliance: Export evidence showed disabled for people without the evidence permission; it is hidden for them. Control ids no longer break across lines.
- Findings: a wrapped detail line started with a dot; separators now end the item before them.
- Lab: three task steps named screens that changed (Changes → Approvals, and two categories).
- History: showed "0 assessments" because the change watch filled it with skipped runs; skipped runs are no longer stored or listed, and the table becomes cards in a narrow blade. A failed load now shows an error with Try again.
- Lab and History in dark on desktop, as the administrator: scenario cards, task steps, the active-scenario banner, the comparison panel and the status pills all stay readable. No change was needed.

### Final pass (all screens, desktop and 375 px, after the platform ran for a few hours)

- History had 221 runs, almost all "change" runs with the same outcome: the indexing job changes a platform setting on every run, and each change led to a new assessment. A change run whose controls all end the same as the last stored run is no longer stored, and setting events within 30 seconds cause one check, not one per setting.
- History on a phone: a long user name split the word "change"; the trigger and the user now wrap as one line.
- During the shared database's connection outage, Findings showed "No open findings here" for a moment; it was the outage (the active scenario couldn't be read), not a state change. Stopping the five old test platforms cut the database connections from about 87 to 8.

36 defects were found and fixed over ten iterations (R1-i0..i3, R2-i1..i3, R3-i1..i3); the list and the trade-offs are in the report (artifact "Security Posture R1 test run", covering releases 1–3).

### Demo tour (in-app, for partner demos)

Overview and Lab have **Demo tour**: 17 steps over the live screens (overview, findings, a finding, approvals, compliance, rules and the GitHub source, history, the MCP agent, Lab). Checked on a local test installation (platform 3.1107) at desktop width and at 375 px:

- The Admin Shell's button reset removed the tour buttons' fill and padding; the selectors now have two classes.
- A tall anchor (the findings list) pushed the caption over it; the spotlight is cut to leave room for the caption, and tall anchors scroll to the top.
- On a phone the anchor was scrolled to the middle of the screen, under the bottom sheet; it now scrolls into the part above the sheet, and the sheet moves to the top for anchors at the end of a page.
- With nothing waiting for approval the step had no anchor; it falls back to the Approvals screen. The GitHub step highlighted the last source instead of the GitHub one.

The GitHub source on a local test installation (platform 3.1107) reaches GitHub and reports `rules/index.json was not found ... on dev` until the `rules/` folder is published.

### R4 (GA hardening: languages, Admin Shell 3.1103, review fixes)

- Admin Shell 3.1103 / vc-shell 2.15: Findings and Compliance filter with VcSearchBar (saved views, filters kept in the blade URL); Rules shows Sources, Controls and Custom rule as blade widgets, with a failed source as a red badge and an alert.
- All 15 platform languages. Checked in Russian (desktop) and Arabic (right-to-left): long category names and field labels now wrap instead of ending in "…".
- Every screen at 375 px after the changes; one defect (a cut-off field label in Custom rule) fixed.
- Clicks did not change for T1–T10; T7 (review a rule update) and T9 (connect a GitHub repository) now start from a widget on the Rules screen, still 2 and 4 clicks.
- The GitHub repository source read `rules/index.json` from a branch on github.com and staged the pack version end to end.

### R5 (Security Guard, 1 Dec 2026, local test installation, platform 3.1107)

Real operations through the platform API, as an administrator, at level 1 (Guarded) unless said otherwise:

| Scenario | Result |
|---|---|
| Storefront-style customer registration | Allowed, nothing recorded |
| Customer account made a backoffice Manager and Administrator | Stopped, GR-0001/GR-0007 (VC-GUARD-001), repeating it reuses the waiting request |
| `platform:security:update` added to a role | Stopped, GR-0002 (VC-GUARD-004) |
| API key for the administrator | Stopped, GR-0003 (VC-GUARD-007) |
| Module install | Stopped, GR-0005 (VC-GUARD-010); let through and recorded for a break-glass account |
| A security setting changed | Recorded (VC-GUARD-011) |
| Guard level through the platform settings API | Refused (403) |
| First break-glass account named | Recorded (VC-GUARD-015); adding oneself later needs approval (GR-0006, VC-GUARD-014) |
| Lockdown (level 3, 1 hour) | Backoffice sign-in refused with the lockdown message; customer and unknown names reach the normal password check; break-glass changes go through; break-glass ended the lockdown alone |
| Level 2 (Strict) | 11th sign-in attempt in a minute from one address → 429 with Retry-After; lowering to 1 waits for a second person (GR-0004) |

Visual pass, desktop and 375 px, English, Russian: Guard screen (levels, who is let through, events), Guard rules (action per level), Approvals (guard requests), Overview (guard line, waiting count). Fixed on the way: approval card badges squeezed on a phone, the waiting count missed guard requests, names broken inside the "Who" column, summaries that didn't say what changes ("account type Customer → Manager; make an Administrator").

Not checked here: approving a request as a second person and repeating the operation with the permit (covered by tests; needs a second signed-in person).

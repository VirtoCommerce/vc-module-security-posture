# Lab and demo

The emulator puts the module into a known situation for tests and partner demos. The Demo tour walks an audience over the live Security screens.

## Emulator

The emulator has no screen: the Lab was removed when the Security posture home took its place. Scenarios are listed and started through the API (`GET /emulator`, `POST /emulator/scenarios/{id}/activate`, `POST /emulator/deactivate`, all but the first need `security-posture:manage`; see [REST API](api.md#emulator-and-timing)). A scenario is a fact overlay: it changes what the module sees, never the platform's real settings.

While a scenario runs:

* every assessment, screen, MCP tool and the change watch use the real facts with the scenario's facts merged on top;
* findings, assessments, change requests and risk acceptances of the scenario are kept apart from the real ones;
* an approved fix changes nothing real: the module marks the finding as fixed inside the scenario;
* evidence packs still contain only real findings.

Activating a scenario (again) deletes what it produced before, then assesses, so every run starts from the same state. Starting a scenario sets `SecurityPosture.Emulator.Enabled` to `true`. Deactivating clears `SecurityPosture.Emulator.ActiveScenario`; the real posture is back at once.

> Don't leave a scenario running on a production installation: scheduled assessments and the change watch would assess the emulated facts. After a demo, stop the scenario and set `SecurityPosture.Emulator.Enabled` back to `false`.

### Scenarios

| Id | Title | Starting state | Tasks |
|---|---|---|---|
| `fresh-install` | Fresh production install | A new Production installation with the `appsettings.json` defaults: Swagger open, 8-character passwords, the seeded admin on its demo password, no MFA | T1, T2, T10 |
| `post-deploy-regression` | Regression after a deployment | A hardened installation; a deployment turned MFA off and opened Swagger again. Two findings come back as Regressed | T1, T6, T3, T4 |
| `advisory-published` | Virto advisory for an installed module | Virto published an advisory for the Catalog module; the installation runs an affected version, and the advisory is exploited in the wild | T1, T2, T7 |
| `stale-integrations` | Stale integrations | Two API keys are old or unused; the ERP integration's OAuth app gets Administrator rights through `client_credentials` | T2, T3, T4, T5 |
| `agents-unchecked` | AI agents without guard rails | Self-registration of AI clients is open to any host, and an MCP tool that deletes promotions runs without approval | T2, T3 |
| `audit-week` | Audit week | A hardened installation preparing for the PCI DSS assessor: export evidence and brief the CIO | T8, T10 |

`post-deploy-regression` has a baseline: on start, the module assesses the problem, then the fixed baseline, then the problem again, so the findings show as Regressed with a history.

The tasks (T1–T10) and their click budgets are described in [Persona, tasks and click budgets](persona-and-tasks.md).

### Timing a task

Each scenario lists its tasks with the planned UI path and the prompt for an agent (`GET /emulator`). There is no timing screen: a test records the clicks and seconds of a task with `POST /api/security-posture/ux/events`, tagged with the task and an iteration label such as `R1-i1`.

Agent tool calls are counted on their own (channel `mcp`). `GET /api/security-posture/ux/metrics` returns the average clicks and seconds per task, iteration, device and channel next to the budget. Results are kept in [UX metrics](ux-metrics.md). `DELETE /api/security-posture/ux/events?iteration=` deletes the events of one iteration.

## Demo tour

The Security posture home offers the tour once, on the first visit in a browser, and keeps a **Take the tour** step in its setup. The tour opens each screen, highlights one part of it and shows a caption next to it. It only opens screens and switches the Rules tab; it clicks nothing else and changes nothing.

| # | Screen | Shows |
|---|---|---|
| 1 | Security posture | Setup in three stages: Watch, Second person, Security Guard |
| 2 | Security posture | What needs you: critical and overdue findings, requests waiting for your approval, Security Guard alerts |
| 3 | Security posture | Start here: the fixes that raise the score the most |
| 4 | Security posture | The security score: target, critical and high findings, Security Guard's mode, open areas |
| 5 | Security posture | How the score is counted: points by severity, and what accepted risks hold back |
| 6 | Findings | Filters and the list (cards on a phone) |
| 7 | Finding | Severity, state, regressions, points |
| 8 | Finding | Request a fix or accept the risk; a second person approves either one |
| 9 | Finding | Why it matters and how to fix it |
| 10 | Finding | The history: who found, fixed and checked it |
| 11 | Approvals | Four-eyes approval with before and after |
| 12 | Approvals | Security Guard requests: becoming a temporary operator, turning Protect off |
| 13 | Security Guard | The modes: Off, Observe, Protect |
| 14 | Security Guard | Operators: permanent from the server configuration, temporary for 1 hour, 4 hours or a day |
| 15 | Security Guard | What needs you, with the step that settles each item |
| 16 | Compliance | Coverage per framework |
| 17 | Compliance | Sealed evidence packs |
| 18 | Rules | The active packs; a new version shows what it would change and another person turns it on |
| 19 | Rules › Sources | A GitHub repository as a rule source; vulnerability databases |
| 20 | Scan history | Every scan with what started it |

The finding steps use the first open finding. When nothing waits for approval, steps 10 and 11 show the Approvals screen itself; when nothing needs you in Security Guard, step 14 shows the modes; when there is no GitHub repository source, step 18 shows the first source.

Controls:

| Key or button | Action |
|---|---|
| → or **Next** | Next step (**Finish** on the last one) |
| ← or **Back** | Previous step |
| Space or **Autoplay** / **Pause** | Play the steps automatically. Each step stays for its reading time, at least 5 seconds |
| Esc or × | Close the tour |
| A dot in the progress bar | Jump to that step |

On a screen narrower than 640 px the caption is a bottom sheet. If the presenter clicks elsewhere during the tour, the next step opens its screen again.

## Run a partner demo

Preparation, on a demo or staging installation (not production):

1. Install Security Posture with the Admin Shell and the MCP module (and the Store module, for the store MFA check).
2. Create two users: a **security officer** with every `security-posture:*` permission except `approve`, and an **approver** with `security-posture:access`, `security-posture:read` and `security-posture:approve`.
3. Add a `GitHubRepository` source so step 18 shows it: a repository with the layout of the module's `rules/` folder (see [Authoring rules](authoring-rules.md#publish-a-pack-to-a-github-repository)). Leave **auto-activate** off: a pack that is not newer than the active one is stored as rejected, a newer one waits in **Rules › Updates**, so nothing changes during the demo.
4. Add an `Osv` source and check it, so real advisories are present.
5. As the officer, start the scenario `post-deploy-regression`: `POST /api/security-posture/emulator/scenarios/post-deploy-regression/activate`.

The demo (about 15 minutes):

1. **Tour.** Select **Take the tour** on the Security posture home and play it with **Autoplay**, or step through it with the arrow keys while you talk.
2. **Regression.** Open a Regressed finding: the history shows when it was fixed and when it came back.
3. **Fix with approval.** As the officer, request the MFA fix. Sign in as the approver in another browser, open **Approvals**, show the before and after, and approve. The finding becomes Fixed, then Resolved after the verification run. Nothing real changed: the scenario is emulated.
4. **Agent.** In Claude (connected to `/admin/mcp`), ask "Did anything regress since yesterday?" and "Request the fix for the MFA finding." The agent asks for confirmation; the request waits for the approver.
5. **Audit.** Activate `audit-week` and open **Compliance** to show the coverage of PCI DSS.
6. **Close.** Deactivate the scenario: the real posture of the installation appears. Create an evidence pack and download it as OSCAL or SARIF; evidence packs always use the real findings, never a scenario's.

After the demo, set `SecurityPosture.Emulator.Enabled` to `false`.

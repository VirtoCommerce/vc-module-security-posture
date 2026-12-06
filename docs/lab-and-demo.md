# Lab and demo

The Lab puts the module into a known situation for tests and partner demos. The Demo tour walks an audience over the live Security screens.

## Lab emulator

**Security › Lab** (needs `security-posture:manage`) lists the scenarios. A scenario is a fact overlay: it changes what the module sees, never the platform's real settings.

While a scenario runs:

* every assessment, screen, MCP tool and the change watch use the real facts with the scenario's facts merged on top;
* findings, assessments, change requests and risk acceptances of the scenario are kept apart from the real ones;
* an approved fix changes nothing real: the module marks the finding as fixed inside the scenario;
* a warning banner on the Lab says that a scenario is active;
* evidence packs still contain only real findings.

**Start** (or **Restart**) deletes what the scenario produced before, then assesses, so every run starts from the same state. Starting a scenario sets `SecurityPosture.Emulator.Enabled` to `true`. **Stop the scenario** clears `SecurityPosture.Emulator.ActiveScenario`; the real posture is back at once.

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

Each scenario lists its tasks with the planned UI path and the prompt for an agent. To measure one:

1. Enter an **Iteration label**, for example `R1-i1`.
2. Select **Time it** on a task. The Lab counts clicks and seconds on the Security screens.
3. Do the task, then select **Done** (or **Cancel**).

Agent tool calls are counted the same way (channel `mcp`). `GET /api/security-posture/ux/metrics` returns the average clicks and seconds per task, iteration, device and channel next to the budget. Results are kept in [UX metrics](ux-metrics.md). `DELETE /api/security-posture/ux/events?iteration=` deletes the events of one iteration.

## Demo tour

The **Demo tour** button is in the toolbar of **Lab**. The Overview offers the tour once, on the first visit in a browser. The tour opens each screen, highlights one part of it and shows a caption next to it. It only opens screens and switches the Rules tab; it clicks nothing else and changes nothing.

| # | Screen | Shows |
|---|---|---|
| 1 | Overview | The score against the target, with this week's change |
| 2 | Overview | What needs attention: critical, regressed, past due, waiting for approval |
| 3 | Overview | Top actions ranked by the points they add |
| 4 | Overview | Scores by category |
| 5 | Findings | Filters and the list (cards on a phone) |
| 6 | Finding | Severity, state, regressions, points |
| 7 | Finding | Request a fix, assign, accept the risk |
| 8 | Finding | Why it matters and how to fix it |
| 9 | Finding | The history: who found, assigned, fixed and verified it |
| 10 | Approvals | Four-eyes approval with before and after |
| 11 | Approvals | Security Guard requests: risky operations waiting for a second person |
| 12 | Security Guard | The mode in force in one sentence; changing it shows its effect first, Custom included |
| 13 | Security Guard | What needs you, with one step for each item |
| 14 | Security Guard | The last 7 days; each count opens those events and how their requests ended |
| 15 | Security Guard | Guard rules: any two modes compared, each rule in plain words |
| 16 | Compliance | Coverage per framework |
| 17 | Compliance | Hash-chained evidence packs |
| 18 | Rules › Updates | Rule packs as code, staged with a dry-run diff |
| 19 | Rules › Sources | A GitHub repository as a rule source; advisories from GitHub, OSV and KEV |
| 20 | Scan history | Every run with its trigger |
| 21 | Overview | **Ask your AI agent**: the same posture through MCP |
| 22 | Lab | Scenarios for demos and tests |

The finding steps use the first open finding. When nothing waits for approval, steps 10 and 11 show the Approvals screen itself; when there is no GitHub repository source, step 19 shows the first source.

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
3. Add a `GitHubRepository` source so step 14 shows it: a repository with the layout of the module's `rules/` folder (see [Authoring rules](authoring-rules.md#publish-a-pack-to-a-github-repository)). Leave **auto-activate** off: a pack that is not newer than the active one is stored as rejected, a newer one waits in **Rules › Updates**, so nothing changes during the demo.
4. Add an `Osv` source and check it, so real advisories are present.
5. As the officer, start the scenario `post-deploy-regression` in the Lab.

The demo (about 15 minutes):

1. **Tour.** Select **Demo tour** in Lab and play it with **Autoplay**, or step through it with the arrow keys while you talk.
2. **Regression.** Open a Regressed finding: the history shows when it was fixed and when it came back.
3. **Fix with approval.** As the officer, request the MFA fix. Sign in as the approver in another browser, open **Approvals**, show the before and after, and approve. The finding becomes Fixed, then Resolved after the verification run. Nothing real changed: the scenario is emulated.
4. **Agent.** In Claude (connected to `/admin/mcp`), ask "Did anything regress since yesterday?" and "Request the fix for the MFA finding." The agent asks for confirmation; the request waits for the approver.
5. **Audit.** Switch to `audit-week` and open **Compliance** to show the coverage of PCI DSS.
6. **Close.** Stop the scenario: the real posture of the installation appears. Create an evidence pack and download it as OSCAL or SARIF; evidence packs always use the real findings, never a scenario's.

After the demo, set `SecurityPosture.Emulator.Enabled` to `false`.

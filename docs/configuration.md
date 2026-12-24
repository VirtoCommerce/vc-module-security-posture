# Configuration

## Settings

All settings are global and live in **Settings › Security Posture**.

### General

| Setting | Type | Default | What it does |
|---|---|---|---|
| `SecurityPosture.Enabled` | Boolean | `true` | When `false`, the scheduled assessment and the change watch do nothing. Start-up assessments, assessments after platform events, manual runs and the screens are not affected. |
| `SecurityPosture.ScheduledAssessment.Enabled` | Boolean | `true` | Turns the recurring job `SecurityPosture.ScheduledAssessment` on or off. |
| `SecurityPosture.ScheduledAssessment.Cron` | Text | `0 3 * * *` | Schedule of the scheduled assessment, cron in UTC. One scheduled run per day is stored; a second run on the same day is skipped. |
| `SecurityPosture.ChangeWatch.Minutes` | Integer | `10` | Registered but not read in this version. The change watch runs every 10 minutes. |
| `SecurityPosture.ScoreTarget` | Integer | `85` | Target score shown on the Security posture home and returned by `get_posture_summary`. |
| `SecurityPosture.RetentionDays` | Integer | `395` | The maintenance job deletes assessments and timing events older than this. Values below 30 are treated as 30. Findings, change requests, risk acceptances and evidence packs are kept. |

### Rules

| Setting | Type | Default | What it does |
|---|---|---|---|
| `SecurityPosture.Rules.FeedCheck.Enabled` | Boolean | `true` | Turns the recurring job `SecurityPosture.FeedCheck` on or off. |
| `SecurityPosture.Rules.FeedCheck.Cron` | Text | `0 * * * *` | When enabled sources are checked, cron in UTC. |

### Emulator

| Setting | Type | Default | What it does |
|---|---|---|---|
| `SecurityPosture.Emulator.Enabled` | Boolean | `false` | Allows emulator scenarios. Starting a scenario (`POST /emulator/scenarios/{id}/activate`) sets it to `true`. |
| `SecurityPosture.Emulator.ActiveScenario` | Text | empty | Id of the running scenario. While it is set (and the emulator is enabled), every assessment and screen uses the scenario's facts. Stopping the scenario clears it. |

See [Lab and demo](lab-and-demo.md).

### Guard

Change the mode on the Guard screen or through `PUT api/security-posture/guard/mode`, not here: the settings API refuses it, so leaving Protect keeps needing another person. Temporary operators are made on the Guard screen too. See [Security Guard](security-guard.md).

| Setting | Type | Default | What it does |
|---|---|---|---|
| `SecurityPosture.Guard.Mode` | Text | `Observe` | `Off`, `Observe` or `Protect`. A new installation starts in Observe; turn Protect on when the setup is done ([Getting started › 3](getting-started.md#3-set-up-security-guard)). |
| `SecurityPosture.Guard.TrustedClients` | Text | empty | Comma-separated OAuth client ids of integrations let through (recorded with reason `trusted client`). |
| `SecurityPosture.Guard.SignInPerMinute` | Integer | `10` | Protect: failed password sign-ins per minute for one user name from one IP address; over all user names from one address, ten times that. Only failed token sign-ins count (the login API counts every attempt), so a storefront's customers behind one proxy address don't share one budget. |
| `SecurityPosture.Guard.SecurityApiPerMinute` | Integer | `60` | Protect: changes to users, roles, API keys and applications per user per minute. |

### Notifications

Security emails, see [Security emails](notifications.md).

| Setting | Type | Default | What it does |
|---|---|---|---|
| `SecurityPosture.Notifications.Enabled` | Boolean | `true` | Turns the security emails on or off. Nothing is sent without the Notifications module. |
| `SecurityPosture.Notifications.AdditionalRecipients` | Text | empty | Comma-separated addresses that receive the emails besides the people with the module's roles. Requests waiting for approval go to approvers only. |
| `SecurityPosture.Notifications.MinSeverity` | Text | `Medium` | `Critical`, `High` or `Medium`: the lowest severity of a new finding that is emailed. |
| `SecurityPosture.Notifications.DailyDigest.Cron` | Text | `0 8 * * *` | Schedule of the daily digest, cron in UTC. |
| `SecurityPosture.Notifications.WeeklyDigest.Cron` | Text | `0 8 * * 1` | Schedule of the weekly digest (Observe only), cron in UTC. |
| `SecurityPosture.Notifications.BackofficeUrl` | Text | empty | The back office address for the links in the emails. The configuration key below takes precedence. |

### Configuration keys

| Key | Default | What it does |
|---|---|---|
| `ConnectionStrings:VirtoCommerce.SecurityPosture` | `ConnectionStrings:VirtoCommerce` | Database of the module |
| `SecurityPosture:SelfUrl` | the first address the server listens on | Base URL for the endpoint probe (`/docs/index.html`, `/ui/playground`, `/health`) |
| `SecurityPosture:StableReleasesUrl` | `https://raw.githubusercontent.com/VirtoCommerce/vc-modules/master/bundles/stable.json` | The list of Stable releases (the one `vc-build update` reads) for the platform release controls `VC-SC-003`..`005`. Read at most every 12 hours; point an installation without internet access at a mirror. Without the list those controls check nothing |
| `SecurityPosture:Feeds:PublicUrl` | `https://vcsecurityfeeds.z13.web.core.windows.net/v1/` | Address of Virto's public feed (system source `virto-public`: Virto's rule packs). Applied on every start when set; when not set, the source keeps its address, so an edited one stays |
| `SecurityPosture:Feeds:PrivateUrl` | none | Address of Virto's private feed (system source `virto-private`: Virto security advisories for customers). Not needed when `PrivateSasToken` is the whole SAS URL Virto Commerce gives, which carries the address of the customer's own container; set it only with a token that is just the query string, or for a mirror. Applied like `PublicUrl` |
| `SecurityPosture:Feeds:PrivateSasToken` | empty | **Secret.** The customer's SAS URL for the private feed, as Virto Commerce gives it: `https://<account>.blob.core.windows.net/cust-<code>/?sv=…&sig=…` (address and token). A query string alone (`sv=…&sig=…`) works with `PrivateUrl`. Wins over a token entered in the source; turns the source on at start unless a person has set it up. Never returned by the API or logged. Set it from a secret store only: environment variable `SecurityPosture__Feeds__PrivateSasToken`, an App Service Key Vault reference, or a Key Vault secret `SecurityPosture--Feeds--PrivateSasToken`; never in a committed `appsettings.json` or a platform setting. See [Virto's feeds](rule-sources.md#virtos-feeds) |
| `SecurityPosture:Feeds:TrustedKey` | Virto's production key, fingerprint `07d96f61b43f875a7f021672cd62edbb6c06735326a2cdf1bbbea4a5e0f1f2e1` | Key id (16 hex characters) or fingerprint (64) of the key Virto's feeds are signed with; written into the `ref` of both feed sources on start. Set it only for a mirror signed with another key |
| `SecurityPosture:Notifications:BackofficeUrl` | the setting `SecurityPosture.Notifications.BackofficeUrl` | The back office address for the links in the security emails, such as `https://admin.example.com`. Set it here rather than in the setting: a database copied from production to staging keeps its settings |
| `VirtoCommerce:PlatformUI:EnvironmentBanner:Name`, `ThemePreset` | empty | The back office's environment ribbon; the security emails name and color the environment the same way, see [Which environment sent it](notifications.md#which-environment-sent-it) |
| `SecurityPosture:Guard:Operators` | empty | Permanent operators of Security Guard: Backoffice user names who make risky changes in Protect at any time. An array in `appsettings.json` (`"SecurityPosture": { "Guard": { "Operators": ["admin"] } }`), a comma-separated string, or environment variables (`SecurityPosture__Guard__Operators__0=admin`). Read-only on the Guard screen; a change needs access to the server and a restart. It is not a platform setting. |

## Jobs

| Job id | Schedule | What it does |
|---|---|---|
| `SecurityPosture.ScheduledAssessment` | `SecurityPosture.ScheduledAssessment.Cron` | Full assessment with trigger `schedule` |
| `SecurityPosture.ChangeWatch` | every 10 minutes, fixed | Collects facts and assesses only when their hash differs from the last assessment |
| `SecurityPosture.FeedCheck` | `SecurityPosture.Rules.FeedCheck.Cron` | Checks every enabled source except **Custom rules** |
| `SecurityPosture.DailyDigest` | `SecurityPosture.Notifications.DailyDigest.Cron` | The daily security digest: new Medium findings and, in Protect, Security Guard's statistics |
| `SecurityPosture.WeeklyDigest` | `SecurityPosture.Notifications.WeeklyDigest.Cron` | The weekly digest in Observe: what Security Guard recorded and what Protect would have stopped |
| `SecurityPosture.Maintenance` | `30 2 * * *`, fixed | Expires risk acceptances past their end date (the finding opens again), expires change requests pending for more than 7 days, expires guard requests pending for more than 7 days and temporary operator rights that ended, deletes history past `RetentionDays` |

## When an assessment runs

| Trigger | When |
|---|---|
| `startup` | Once per module version and day, after the platform has started |
| `schedule` | The scheduled assessment |
| `change` | The change watch saw new facts; a platform setting outside `SecurityPosture.*` changed; a user changed; a fix was applied or rolled back |
| `manual` | **Scan now** or `POST /api/security-posture/assessments` |
| `agent` | The MCP tool `run_assessment` |
| `rule-pack` | A rule pack version was activated |
| `emulator` | An emulator scenario started |

Only one assessment runs at a time in a process; the others wait.

## The change watch

Some changes raise no platform event: roles, API keys, OAuth applications, installed modules, configuration after a deployment. The change watch covers them. Every 10 minutes it collects the facts, hashes them and compares the hash with the last assessment. When the hash differs, it runs an assessment.

Platform jobs change settings often (the indexing job does so on every run), so many changes don't affect any control. A `change` assessment in which every control has the same outcome as the last stored run is not stored. The last run takes the new hash, so the watch does not ask again.

Platform events (`ObjectSettingChangedEvent`, `UserChangedEvent`) also start an assessment. Several events within 30 seconds start one assessment; the change watch catches anything later.

## Score

Each evaluated control earns its points when every asset it checks passes:

| Severity | Points |
|---|---|
| Critical | 10 |
| High | 5 |
| Medium | 2 |
| Low | 1 |

Score = earned points / possible points × 100, overall and per category. Controls that are not applicable or disabled don't count. With no evaluated control the score is 100. A failing control weighs as its worst failure: a `from-advisory` control (`VC-SC-001`) costs the points of its worst advisory, as its finding shows (a Medium advisory costs 2), and counts as High while it passes. A severity set in the profile wins over the advisory, for the finding and for the score.

An accepted risk closes the finding but not the check: the control still fails and earns no points. The score card on the home says how many score points accepted risks hold back, when the first acceptance ends, and opens them in **Findings › With accepted risk**; **How the score is counted** shows the points earned and possible. The summary API returns the same as `scoreBreakdown` (`pointsEarned`, `pointsPossible`, `heldByAcceptedRisks`, `acceptedRisks`, `acceptedChecks`, `nextAcceptanceExpiry`, `heldByOther`).

## Profile

The profile adapts the controls of the active packs to one installation without changing the packs, so it survives pack updates. The module has one default profile, **VC Recommended** (id `vc-recommended`), created on first use.

Read it with `GET /api/security-posture/profile` (`security-posture:read`) and save it with `PUT /api/security-posture/profile` (`security-posture:manage`).

| Field | What it does |
|---|---|
| `overrides[].controlId` | The control to change |
| `overrides[].enabled` | `false` disables the control; its result is `Disabled` with the reason as detail |
| `overrides[].severity` | `critical`, `high`, `medium` or `low`; used for the score and the severity of its findings |
| `overrides[].parameters` | Values that replace the control's `parameters`, for example `{ "maxAgeDays": 180 }` for `VC-API-003` |
| `overrides[].reason` | Why; shown with a disabled control |
| `slaDays` | Days to fix per severity. Defaults: `Critical` 7, `High` 30, `Medium` 90, `Low` 180. Use these capitalized keys. |

Example:

```json
{
  "id": "vc-recommended",
  "name": "VC Recommended",
  "overrides": [
    { "controlId": "VC-APP-010", "enabled": false, "reason": "Search window is limited by the hosting proxy" },
    { "controlId": "VC-API-003", "severity": "high", "parameters": { "maxAgeDays": 180 } }
  ],
  "slaDays": { "Critical": 3, "High": 14, "Medium": 60, "Low": 180 }
}
```

The due date of a finding is set when it opens or regresses; changing the SLA does not move existing due dates.

`rules/profiles/vc-recommended-production.yaml` shows the planned YAML form of a profile. The module does not read that file; it stores the profile in the database.

## Environments

A control can apply to some environments only (`appliesTo.environments` in the pack). The module takes the environment from the ASP.NET Core host (`ASPNETCORE_ENVIRONMENT`); when it is not known, it assumes `Production`. Most hardening controls of the built-in pack apply to `Production` only: in `Development` or `Staging` they are reported as not applicable and don't count in the score.

Set `ASPNETCORE_ENVIRONMENT` correctly on every environment, or a production installation is assessed with the wrong set of controls.

## Facts and privacy

Fact providers read configuration through an allowlist and never read secret values. For `SecureString` settings only whether a value is set is recorded. Evidence on a finding holds the fact values the rule reads. `GET /api/security-posture/facts` shows the whole snapshot. See [Authoring rules › Facts](authoring-rules.md#facts) for the list.

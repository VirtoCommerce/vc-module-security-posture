# Getting started

This guide is for system integrators who install Security Posture for a customer and hand it over to the customer's security officer.

## Requirements

| Item | Version | Why |
|---|---|---|
| Virto Commerce Platform | 3.1107.0 or later | Required |
| `VirtoCommerce.AdminShell` | 3.1101.0 or later, optional | The Security screens are an Admin Shell plugin. Without it, use the REST API or MCP |
| `VirtoCommerce.MCP` | 3.1004.0 or later, optional | Serves the Security Posture tools to AI agents on `/admin/mcp` |
| `VirtoCommerce.Store` | 3.1015.0 or later, optional | Lets the module check store settings (for example store MFA mode) |

The database is the platform database. The module reads the connection string `ConnectionStrings:VirtoCommerce.SecurityPosture` and falls back to `ConnectionStrings:VirtoCommerce`. SQL Server, MySQL and PostgreSQL are supported through the platform's `DatabaseProvider` setting. Migrations run at start-up.

## 1. Install the module

Install it like any other module: from **Modules** in the back office, or by adding `VirtoCommerce.SecurityPosture` to the solution's package list for `vc-build install` in CI. Then restart the platform.

On the first start after installation the module:

1. creates two system rule sources: **Virto best practices (built in)** and **Custom rules**;
2. loads the built-in pack `vc-best-practices` and activates it;
3. adds the advisory sources **OSV.dev** and **CISA KEV** (see step 4);
4. creates the default profile **VC Recommended**;
5. starts **Security Guard** in Observe: risky security operations are recorded, nothing is blocked (see step 3);
6. runs a first assessment in the background.

The first score is available a few seconds after the platform has started.

## 2. Give people access

Create two roles. Keep requester and approver in separate roles: the module refuses an approval by the person who made the request, but a role that holds both permissions makes it easy to forget that a second person is needed.

| Role | Permissions | Who |
|---|---|---|
| Security officer | `security-posture:access`, `security-posture:read`, `security-posture:assess`, `security-posture:remediate`, `security-posture:accept-risk`, `security-posture:evidence`, `security-posture:manage` | The person who owns the posture; reviews findings, requests fixes, manages rules, exports evidence |
| Security approver | `security-posture:access`, `security-posture:read`, `security-posture:approve` | A platform administrator or a second security person; approves or rejects fixes and risk acceptances |
| Auditor (optional) | `security-posture:access`, `security-posture:read`, `security-posture:evidence` | Reads coverage and downloads evidence |

Notes:

* Only `security-posture:approve` lets a person approve. There are no approvers for a limited time.
* The MCP tool `investigate_signins` also needs the platform permission `platform:security:sign_in_log:read`.

## 3. Set up Security Guard

Security Guard checks risky security operations before they run: making someone an administrator, privileged roles, API keys and OAuth apps with administrator rights, module installs, security settings, impersonation. A new installation starts in **Observe**, so setting the installation up isn't blocked. Do the following in this order, then turn Protect on in **Security › Security Guard**:

1. **Name the permanent operators**: the people who always make security changes (one or two administrators). Put them in the server configuration, then restart the platform: `"SecurityPosture": { "Guard": { "Operators": ["admin"] } }` in `appsettings.json`, or `SecurityPosture__Guard__Operators__0=admin` as an environment variable. The Guard screen shows them read-only. Everybody else becomes a temporary operator when needed; the Guard screen shows who made the changes of the last week that Protect would stop, and you can make those people temporary operators from the confirmation dialog.
2. **Give the roles from step 2 to two different people.** In Protect, a Backoffice user becomes a temporary operator for 1 hour to 1 day: a security officer (`manage` or `approve`) makes them one at once, or they ask for it themselves and another person with `security-posture:approve` approves it in **Approvals**. With one person, nobody could approve.
3. **Name the trusted clients**: the OAuth client ids of integrations that change users, roles or settings (for example an ERP sync or a deployment through the API). They are let through and recorded. `vc-build install` doesn't go through the API and isn't checked.
4. **Turn Protect on.** It applies at once, but only after step 2: without a second person who can approve, Protect is refused. Leaving it later needs a second person.

From then on, a risky change answers 403 unless a permanent operator, a temporary operator or a trusted client makes it; the message points to **Security › Security Guard**, where the person can become a temporary operator. In an emergency a security officer can open operator rights for themself for an hour (recorded) or stop everything: end all temporary operators and sign out the Backoffice. See [Security Guard](security-guard.md).

Until this is done, the built-in pack reports it as findings: **VC-IAM-010** (a security officer and a separate approver are named) and **VC-IAM-011** (Security Guard is in Protect mode). Both close at the next assessment after the step is done.

## 4. Check the vulnerability sources

The built-in pack contains the control `VC-SC-001` (no installed package has a known vulnerability). On the first start the module adds two advisory sources in **Security › Rules › Sources**:

| Source | Calls | Sends |
|---|---|---|
| **OSV.dev (NuGet advisories)** | `api.osv.dev` | the names and versions of the installed NuGet packages |
| **CISA Known Exploited Vulnerabilities** | `www.cisa.gov` | nothing |

Where these calls aren't allowed, disable both sources and use a local mirror; see [Rule and advisory sources](rule-sources.md) for air-gapped installations. Add **GitHub Advisories** (`GitHubAdvisories`, location empty) if you want a second advisory database; a token raises its rate limit above 60 requests an hour. Select **Check** on a source to load it now instead of at the next hourly check.

## 5. Run the first assessment

Open **Security › Security posture** and select **Scan now** (needs `security-posture:assess`). The home shows, from the top:

* **Setup**: three stages (Watch: first scan, updates, tour; Second person: security officer, approver; Security Guard: operators, Protect mode), in their own section at the top while they aren't done;
* **What needs you**: what waits for this person, regressions, findings past their due date, rule updates, and Security Guard alerts (emergency access, changes stopped in the last 7 days, temporary operators now);
* **Security score**: the score against the target (`SecurityPosture.ScoreTarget`, default 85) and its change over the last week, open findings by severity as chips, and a Security Guard status chip;
* **Start here**: the fixes that add the most points, risks that are worse together first;
* **Who can approve**: whether a second person holds `security-posture:approve`.

**Download PDF**, next to **Scan now** and **Scan history** in the toolbar, prints the open findings for the team.

Open a finding to see why it matters, the evidence the check saw, the fix and the history.

## 6. Review the settings

Open **Settings › Security Posture** and check at least:

| Setting | Default | Decide |
|---|---|---|
| `SecurityPosture.ScheduledAssessment.Cron` | `0 3 * * *` | When the daily assessment runs (UTC) |
| `SecurityPosture.ScoreTarget` | `85` | The customer's target score |
| `SecurityPosture.Rules.FeedCheck.Cron` | `0 * * * *` | How often sources are checked |
| `SecurityPosture.RetentionDays` | `395` | How long assessment history is kept (PCI DSS asks for 12 months) |
| `SecurityPosture.Emulator.Enabled` | `false` | Keep it `false` in production |

All settings are listed in [Configuration](configuration.md).

## 7. Fit the profile to the installation

Some controls do not apply to every customer. Instead of ignoring a finding, change the default profile with `PUT /api/security-posture/profile` (needs `security-posture:manage`):

* disable a control with a reason;
* change a control's severity;
* change a threshold (`parameters`), for example the maximum API key age;
* change the days to fix per severity.

See [Configuration › Profile](configuration.md#profile).

## 8. Hand over

Walk the security officer through the weekly routine:

1. **Security posture**: what needs you, the score, what regressed, what is late.
2. **Security Guard**: what needs a person now, and what was blocked or recorded in the last 7 days.
3. **Findings**: request automatic fixes, accept risks with an end date. When other open findings of the same check have the same problem, **Send for all** sends one request for all of them.
4. **Approvals**: the approver decides on fixes, risk acceptances and Security Guard requests. Risk acceptances sent together are one card with one decision.
5. **Compliance**: coverage per framework and evidence packs for auditors.
6. **Rules**: review staged rule updates before activating them.

The built-in **Demo tour** shows the same path in 20 steps. **What needs you** offers it to each person until they take it or choose **Not now**; the answer is kept in their user profile (`SecurityPosture.Tour.Taken`), so another browser or device doesn't offer it again; it stays in the **Watch** stage of the setup. See [Lab and demo](lab-and-demo.md).

## Hosting notes

* **Platform release.** Three controls compare the platform version with the Stable releases Virto publishes (see `SecurityPosture:StableReleasesUrl`): `VC-SC-003` (medium) when the platform is one Stable release behind or is an Edge build between two Stable releases; `VC-SC-004` (critical) when it is two or more Stable releases behind, because Virto ships hotfixes only for the two latest Stable releases; `VC-SC-005` (medium) when the platform runs the latest Stable release but a newer hotfix build of it is out. Each finding names the update, such as *Stable 16 (3.1076.28)*. A version newer than the latest Stable release is Edge and gets no finding.
* **Endpoint probe.** The module probes `/docs/index.html`, `/ui/playground` and `/health` on its own address. Behind a proxy, or when the server listens on several addresses, set `SecurityPosture:SelfUrl` to the address the module should probe.
* **Several instances.** Source tokens are encrypted with ASP.NET Core Data Protection. Share the data protection keys between instances (for example in Redis), or an instance can't read a token saved on another.
* **Outbound traffic.** Source checks call `api.github.com`, `api.osv.dev` and `www.cisa.gov` unless you point the sources elsewhere. Allow these hosts or use local sources.

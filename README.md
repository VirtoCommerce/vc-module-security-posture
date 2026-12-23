# Security Posture Module

[![CI status](https://github.com/VirtoCommerce/vc-module-security-posture/workflows/Module%20CI/badge.svg?branch=dev)](https://github.com/VirtoCommerce/vc-module-security-posture/actions?query=workflow%3A"Module+CI")

## Overview

The Security Posture module finds security misconfigurations and vulnerable libraries in a Virto Commerce installation and helps fix them. It collects read-only facts about the platform (identity options, sessions, settings, API keys, modules, loaded libraries, configuration), evaluates them against versioned rule packs written in YAML with CEL expressions, and turns every failing check into a finding with a due date and a history. Fixes and risk acceptances follow a four-eyes flow: one person requests, another approves. The module keeps the evidence for PCI DSS and other audits and exposes the same posture to AI agents through the MCP module.

![The Security posture home: what needs you, the score and the categories](docs/media/security-posture.png)

## Key Features

* **Assessments** — on start-up, on a schedule, after platform changes (settings, users) and through a change watch that compares facts every 10 minutes; runs that change nothing are not stored
* **Score** — 0–100, weighted by severity (Critical 10, High 5, Medium 2, Low 1), overall and per category, with a target and a weekly trend
* **Findings lifecycle** — Open, In progress, Fix proposed, Fixed, Resolved, Regressed, Risk accepted, False positive; regressions are detected when a resolved check fails again
* **Four-eyes remediation** — automatic fixes (set a setting, set a store setting, deactivate an API key) with a before/after preview, a precondition check, verification by a new assessment and rollback
* **Risk acceptance** — up to 90 days, with a reason and a compensating control; the finding opens again when it expires
* **Rules as code** — VC Rule Pack v1 (YAML, CEL); new pack versions are staged with a dry-run diff and activated by a person
* **Rule and advisory sources** — built-in pack, local folder, signed feed, GitHub repository, GitHub Advisory Database, OSV, CISA KEV; Virto's public feed (rule packs) and private feed (security advisories, read with the SAS URL Virto Commerce gives each customer) on every installation
* **Vulnerable library detection** — every loaded assembly, the .NET and ASP.NET Core runtime, and what the platform and modules ship, matched against OSV and GitHub advisories
* **Compliance evidence** — framework coverage (PCI DSS 4.0.1, OWASP ASVS 5.0, ...) and hash-chained evidence packs exported as JSON, OSCAL or SARIF
* **AI agents** — MCP tools and prompts on `/admin/mcp` when the MCP module is installed; changes always wait for a person
* **Security Guard** — risky security operations (a customer made an administrator, privileged roles and permissions, API keys and OAuth apps with administrator rights, module installs, security settings, impersonation) are checked before they run. Three modes: Off, Observe (only recorded) and Protect (only permanent operators from the server configuration, temporary operators a security officer gave 1 to 24 hours, and trusted integrations, plus rate limits; anyone else is refused). See [Security Guard](docs/security-guard.md)
* **Security emails** — new Critical and High findings after the assessment that found them, changes Security Guard stopped, emergency access, requests waiting for an approver, and daily and weekly digests, through the Notifications module. They go to the people with the module's roles plus the addresses you add, and the subject and a colored band say which environment sent them. See [Security emails](docs/notifications.md)
* **Emulator and demo tour** — emulated scenarios for tests and partner demos (API only), and a 19-step guided tour over the live screens
* **Multi-database support** — SQL Server, MySQL and PostgreSQL via dedicated EF Core provider assemblies

## Getting started

Install the module and restart the platform. That's all it needs to start: it scans the installation in the background, and the first results are in **Security** in the back office a few seconds later. Nothing is blocked and nothing is changed until a person decides.

The six things you'll do most, in the order a security officer meets them. Installation, roles and the full setup for a system integrator are in [Getting started](docs/getting-started.md).

### 1. See what needs you

**Security › Security posture** is the home page. It tells you what to do first.

![What needs you on the Security posture page](docs/media/getting-started/1-what-needs-you.png)

1. **Blocked operations**: risky changes Security Guard stopped in the last 7 days. Check they were attacks, not your own team.
2. **Critical findings**: each one leaves the store open to attack now. Start here.
3. **Vulnerable modules**: a Virto security advisory says a module you run has a known problem, and which update fixes it.

Lower on the same page:

![Security score](docs/media/getting-started/1-score.png)

1. **Security score**: 0 to 100 against your target (85 by default), and how it changed this week.
2. **Categories**: where the open findings are (API, identity, AI agents, data, modules).
3. **Start here**: the fixes that add the most points, risks that are worse together first.

**Scan now** at the top runs a new check; **Download PDF** prints the open findings for your team.

### 2. Understand a finding

**Security › Findings** lists every problem the scan found. Open one, and it explains itself in plain words:

![A finding](docs/media/getting-started/2-finding.png)

1. **How to fix**: the exact setting or action, and the date it is due.
2. **Accept the risk**: when the fix has to wait, accept the risk for a limited time, with a reason. It opens again when the time runs out.
3. **Why it matters**: what an attacker could do, and the audit requirement it maps to (here PCI DSS 8.3.4).
4. **What the check saw**: the values the check found, next to the expected ones.

### 3. Fix it with a second person

Where the module can apply the fix itself (an **Automatic fix**), you request it, and somebody else approves it. One person can never change security alone.

![Request a fix](docs/media/getting-started/3-request-fix.png)

1. **The change**: the setting before and after, and what it affects.
2. **Note for the approver**: why now.
3. **Submit request**: nothing changes yet.

The approver (a person with `security-posture:approve`) sees the request in **Security › Approvals**:

![Approve a fix](docs/media/getting-started/3-approve.png)

1. **The request**: what it fixes and who asked for it.
2. **The change** and the requester's note.
3. **Approve and apply**: the fix is applied at once, then checked by a new scan. **Reject** sends it back.

### 4. Stop risky changes

**Security › Security Guard** checks risky security changes before they run: making someone an administrator, privileged roles, admin API keys, module installs, security settings.

![Security Guard](docs/media/getting-started/4-security-guard.png)

1. **Mode**: **Observe** only records risky changes (where every installation starts); **Protect** lets only operators make them and refuses everyone else. Turn Protect on once a second person can approve, see [Security Guard](docs/security-guard.md).
2. **Last 7 days**: how many risky changes were blocked and how many recorded.
3. **What needs you**: the blocked changes to review.

### 5. Prove it to an auditor

**Security › Compliance** shows how the controls cover a framework, and exports the evidence.

![Compliance](docs/media/getting-started/5-compliance.png)

1. **Framework**: PCI DSS 4.0.1, OWASP ASVS 5.0 and others.
2. **Summary**: requirements passing, failing and with an accepted risk.
3. **Requirements**: each one with its status and the controls that check it.
4. **Export evidence**: findings, approvals and coverage for the last 90 days, sealed with a hash chain so any later change shows.

### 6. Keep the rules current

**Security › Rules** is where new checks come in. Virto publishes them in signed feeds; nothing becomes active until a person activates it.

![Rules and sources](docs/media/getting-started/6-rules-and-sources.png)

1. **Updates waiting for review**: a new pack version, with what it would change in your score and findings.
2. **Activate** (or **Dismiss**): only after you looked.
3. **Virto Commerce security advisories (customers)**: Virto's private feed of security advisories, read with the address and token Virto Commerce gives each customer. See [Virto's feeds](docs/rule-sources.md#virtos-feeds).
4. **Virto Commerce rules (public)**: Virto's public rule packs, for every installation.

### Turning on lockout for an existing account (VC-IAM-006)

The platform locks an account after too many failed sign-ins only when the account allows it (`LockoutEnabled`). Accounts created long ago, often `admin`, may not, and the platform has no screen or API to change it yet: the users API keeps the value as it was. Until it does, change it in the database:

1. Stop the platform. A running platform keeps the user in its cache and writes the old value back at the next sign-in.
2. Run the statement for your database, with the user names of the finding:

   ```sql
   -- SQL Server
   UPDATE [AspNetUsers] SET [LockoutEnabled] = 1 WHERE [UserName] IN ('admin');
   -- PostgreSQL
   UPDATE "AspNetUsers" SET "LockoutEnabled" = true WHERE "UserName" IN ('admin');
   -- MySQL
   UPDATE `AspNetUsers` SET `LockoutEnabled` = 1 WHERE `UserName` IN ('admin');
   ```

3. Start the platform and run **Scan now**: the finding closes.

On a hosted environment (Virto Cloud), ask the hosting team to run it in the next maintenance window. Lockout works with the limits of `IdentityOptions:Lockout` (VC-IAM-003): 10 failed sign-ins lock the account for 30 minutes, so nobody can be locked out for good.

## Configuration

### Application Settings

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `SecurityPosture.Enabled` | Boolean | `true` | Turns the scheduled assessment and the change watch on or off |
| `SecurityPosture.ScheduledAssessment.Enabled` | Boolean | `true` | Runs the scheduled assessment |
| `SecurityPosture.ScheduledAssessment.Cron` | Text | `0 3 * * *` | Schedule of the assessment (cron, UTC) |
| `SecurityPosture.ChangeWatch.Minutes` | Integer | `10` | Registered, not used yet: the change watch runs every 10 minutes |
| `SecurityPosture.ScoreTarget` | Integer | `85` | Target score shown on the overview |
| `SecurityPosture.RetentionDays` | Integer | `395` | Assessments and timing events older than this are deleted (minimum 30) |
| `SecurityPosture.Rules.FeedCheck.Enabled` | Boolean | `true` | Checks rule and advisory sources on a schedule |
| `SecurityPosture.Rules.FeedCheck.Cron` | Text | `0 * * * *` | Schedule of the source check (cron, UTC) |
| `SecurityPosture.Emulator.Enabled` | Boolean | `false` | Allows emulator scenarios; keep it off in production |
| `SecurityPosture.Emulator.ActiveScenario` | Text | empty | The running emulator scenario; empty when none runs |
| `SecurityPosture.Notifications.Enabled` | Boolean | `true` | Sends the security emails (needs the Notifications module) |
| `SecurityPosture.Notifications.AdditionalRecipients` | Text | empty | Addresses besides the people with the module's roles |
| `SecurityPosture.Notifications.MinSeverity` | Text | `Medium` | Lowest severity of a new finding that is emailed |
| `SecurityPosture.Notifications.DailyDigest.Cron` | Text | `0 8 * * *` | Schedule of the daily digest (cron, UTC) |
| `SecurityPosture.Notifications.WeeklyDigest.Cron` | Text | `0 8 * * 1` | Schedule of the weekly digest in Observe (cron, UTC) |
| `SecurityPosture.Notifications.BackofficeUrl` | Text | empty | Back office address for the links in the emails |

See [Configuration](docs/configuration.md) for jobs, the change watch, the profile and environments.

### Permissions

| Permission | Description |
|------------|-------------|
| `security-posture:access` | Open the Security section |
| `security-posture:read` | View the posture, findings, compliance coverage and rules |
| `security-posture:assess` | Run an assessment |
| `security-posture:remediate` | Request fixes, reopen findings |
| `security-posture:approve` | Approve or reject fixes and risk acceptances, roll back fixes, mark false positives |
| `security-posture:accept-risk` | Request or revoke a risk acceptance |
| `security-posture:evidence` | Create and export compliance evidence |
| `security-posture:manage` | Manage rule sources, rule packs, custom rules, the profile and emulator scenarios |

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Web Layer (API controller, Admin Shell plugin, module init)│
├─────────────────────────────────────────────────────────────┤
│  MCP Layer (tools, prompts; only with the MCP module)       │
├─────────────────────────────────────────────────────────────┤
│  Data Layer (fact providers, CEL evaluator, sources, jobs)  │
├──────────┬──────────────┬──────────────┬────────────────────┤
│ SqlServer│    MySql     │  PostgreSql  │  DB Providers      │
├──────────┴──────────────┴──────────────┴────────────────────┤
│  Core Layer (domain models, service interfaces, constants)  │
└─────────────────────────────────────────────────────────────┘
```

### Assessment Flow

1. A **trigger** starts an assessment: start-up, schedule, change watch, a platform event, a person, an agent or a rule pack activation
2. `FactCollector` asks every `IFactProvider` for its area of facts; secrets are never read, only whether they are set
3. `ControlRegistry` returns the controls of every active rule pack; the profile disables controls or overrides severity and parameters
4. `CelRuleEvaluator` evaluates each CEL check per asset; `AdvisoryMatcher` matches packages against stored advisories
5. `ScoreCalculator` computes the score; a change-triggered run with the same outcomes as the last one is not stored
6. Findings are opened, resolved or marked regressed, and domain events are published

## Components

### Projects

| Project | Layer | Purpose |
|---------|-------|---------|
| `VirtoCommerce.SecurityPosture.Core` | Core | Domain models, service interfaces, events, settings and permissions |
| `VirtoCommerce.SecurityPosture.Data` | Data | Fact providers, rule evaluation, sources, services, jobs, EF Core repository, built-in pack and emulator scenarios |
| `VirtoCommerce.SecurityPosture.Data.SqlServer` | Data | SQL Server migrations |
| `VirtoCommerce.SecurityPosture.Data.MySql` | Data | MySQL migrations |
| `VirtoCommerce.SecurityPosture.Data.PostgreSql` | Data | PostgreSQL migrations |
| `VirtoCommerce.SecurityPosture.MCP` | MCP | MCP tools, prompts and the `mcp` fact provider |
| `VirtoCommerce.SecurityPosture.Web` | Web | REST API, Admin Shell plugin, store fact provider, module bootstrapping |

### Key Services

| Service | Interface | Responsibility |
|---------|-----------|----------------|
| `AssessmentService` | `IAssessmentService` | Runs assessments, upserts findings, compares runs |
| `FactCollector` | `IFactCollector` | Collects and hashes the fact snapshot |
| `CelRuleEvaluator` | `IRuleEvaluator` | Evaluates CEL checks per asset |
| `ControlRegistry` | `IControlRegistry` | Caches the controls of active packs |
| `RuleSourceService` | `IRuleSourceService` | Reads sources, stages and activates pack versions, stores advisories |
| `FindingService` | `IFindingService` | Searches findings, false positives, reopen, import |
| `ChangeRequestService` | `IChangeRequestService` | Fix preview, four-eyes approval, apply, verify, roll back |
| `RiskAcceptanceService` | `IRiskAcceptanceService` | Risk acceptances and their expiry |
| `EvidenceService` | `IEvidenceService` | Evidence packs and their export |
| `EmulatorService` | `IEmulatorService` | Emulator scenarios (fact overlays) |
| `SetupStatusService` | `ISetupStatusService` | Role counts for the home's setup stages |

### REST API

Base route: `api/security-posture`. Main groups: `summary`, `coverage`, `assessments`, `findings`, `changes`, `risk-acceptances`, `controls`, `sources`, `packs`, `rules`, `facts`, `advisories`, `evidence`, `profile`, `setup`, `guard`, `emulator`, `ux`. See [REST API and events](docs/api.md) for every endpoint and its permission.

## Documentation

* [Getting started](docs/getting-started.md)
* [Configuration](docs/configuration.md)
* [Security emails](docs/notifications.md)
* [Rule and advisory sources](docs/rule-sources.md)
* [Authoring rules](docs/authoring-rules.md)
* [Vulnerability scanning](docs/vulnerability-scanning.md)
* [MCP and AI agents](docs/mcp-and-agents.md)
* [REST API and events](docs/api.md)
* [Lab and demo](docs/lab-and-demo.md)
* [Persona, tasks and click budgets](docs/persona-and-tasks.md)
* [UX metrics](docs/ux-metrics.md)
* [Rule pack publishing](rules/PUBLISHING.md)
* [View on GitHub](https://github.com/VirtoCommerce/vc-module-security-posture/)

## References

* [Deployment](https://docs.virtocommerce.org/platform/developer-guide/Tutorials-and-How-tos/Tutorials/deploy-module-from-source-code/)
* [Installation](https://docs.virtocommerce.org/platform/user-guide/modules-installation/)
* [Home](https://virtocommerce.com)
* [Community](https://www.virtocommerce.org)
* [Download latest release](https://github.com/VirtoCommerce/vc-module-security-posture/releases/latest)

## License

Copyright (c) Virto Solutions LTD.  All rights reserved.

This software is licensed under the Virto Commerce Open Software License (the "License"); you
may not use this file except in compliance with the License. You may
obtain a copy of the License at http://virtocommerce.com/opensourcelicense.

Unless required by the applicable law or agreed to in written form, the software
distributed under the License is provided on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
implied.

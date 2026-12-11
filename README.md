# Security Posture Module

[![CI status](https://github.com/VirtoCommerce/vc-module-security-posture/workflows/Module%20CI/badge.svg?branch=dev)](https://github.com/VirtoCommerce/vc-module-security-posture/actions?query=workflow%3A"Module+CI")

## Overview

The Security Posture module finds security misconfigurations and vulnerable libraries in a Virto Commerce installation and helps fix them. It collects read-only facts about the platform (identity options, sessions, settings, API keys, modules, loaded libraries, configuration), evaluates them against versioned rule packs written in YAML with CEL expressions, and turns every failing check into a finding with an owner, a due date and a history. Fixes and risk acceptances follow a four-eyes flow: one person requests, another approves. The module keeps the evidence for PCI DSS and other audits and exposes the same posture to AI agents through the MCP module.

## Key Features

* **Assessments** — on start-up, on a schedule, after platform changes (settings, users) and through a change watch that compares facts every 10 minutes; runs that change nothing are not stored
* **Score** — 0–100, weighted by severity (Critical 10, High 5, Medium 2, Low 1), overall and per category, with a target and a weekly trend
* **Findings lifecycle** — Open, In progress, Fix proposed, Fixed, Resolved, Regressed, Risk accepted, False positive; regressions are detected when a resolved check fails again
* **Four-eyes remediation** — automatic fixes (set a setting, set a store setting, deactivate an API key) with a before/after preview, a precondition check, verification by a new assessment and rollback
* **Risk acceptance** — up to 90 days, with a reason and a compensating control; the finding opens again when it expires
* **Rules as code** — VC Rule Pack v1 (YAML, CEL); new pack versions are staged with a dry-run diff and activated by a person
* **Rule and advisory sources** — built-in pack, local folder, signed feed, GitHub repository, GitHub Advisory Database, OSV, CISA KEV
* **Vulnerable library detection** — every loaded assembly, the .NET and ASP.NET Core runtime, and what the platform and modules ship, matched against OSV and GitHub advisories
* **Compliance evidence** — framework coverage (PCI DSS 4.0.1, OWASP ASVS 5.0, ...) and hash-chained evidence packs exported as JSON, OSCAL or SARIF
* **AI agents** — MCP tools and prompts on `/admin/mcp` when the MCP module is installed; changes always wait for a person
* **Security Guard** — risky security operations (a customer made an administrator, privileged roles and permissions, API keys and OAuth apps with administrator rights, module installs, security settings, impersonation) are checked before they run. Three modes: Off, Observe (only recorded) and Protect (only permanent operators from the server configuration, temporary operators a security officer or a second person approved, and trusted integrations, plus rate limits). See [Security Guard](docs/security-guard.md)
* **Emulator and demo tour** — emulated scenarios for tests and partner demos (API only), and a 19-step guided tour over the live screens
* **Multi-database support** — SQL Server, MySQL and PostgreSQL via dedicated EF Core provider assemblies

## Configuration

### Application Settings

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `SecurityPosture.Enabled` | Boolean | `true` | Turns the scheduled assessment and the change watch on or off |
| `SecurityPosture.ScheduledAssessment.Enabled` | Boolean | `true` | Runs the scheduled assessment |
| `SecurityPosture.ScheduledAssessment.Cron` | Text | `0 3 * * *` | Schedule of the assessment (cron, UTC) |
| `SecurityPosture.ChangeWatch.Minutes` | Integer | `10` | Registered, not used yet: the change watch runs every 10 minutes |
| `SecurityPosture.ScoreTarget` | Integer | `85` | Target score shown on the overview |
| `SecurityPosture.PreviewFeatures` | Boolean | `false` | Shows My findings, owners and due dates, and temporary approvers |
| `SecurityPosture.RetentionDays` | Integer | `395` | Assessments and timing events older than this are deleted (minimum 30) |
| `SecurityPosture.Rules.FeedCheck.Enabled` | Boolean | `true` | Checks rule and advisory sources on a schedule |
| `SecurityPosture.Rules.FeedCheck.Cron` | Text | `0 * * * *` | Schedule of the source check (cron, UTC) |
| `SecurityPosture.Emulator.Enabled` | Boolean | `false` | Allows emulator scenarios; keep it off in production |
| `SecurityPosture.Emulator.ActiveScenario` | Text | empty | The running emulator scenario; empty when none runs |

See [Configuration](docs/configuration.md) for jobs, the change watch, the profile and environments.

### Permissions

| Permission | Description |
|------------|-------------|
| `security-posture:access` | Open the Security section |
| `security-posture:read` | View the posture, findings, compliance coverage and rules |
| `security-posture:assess` | Run an assessment |
| `security-posture:remediate` | Request fixes, assign findings, mark false positives |
| `security-posture:approve` | Approve or reject fixes and risk acceptances, roll back fixes |
| `security-posture:accept-risk` | Request or revoke a risk acceptance |
| `security-posture:evidence` | Create and export compliance evidence |
| `security-posture:manage` | Manage rule sources, rule packs, custom rules, the profile, emulator scenarios and temporary approvers |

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
| `FindingService` | `IFindingService` | Searches findings, assignment, false positives, import |
| `ChangeRequestService` | `IChangeRequestService` | Fix preview, four-eyes approval, apply, verify, roll back |
| `RiskAcceptanceService` | `IRiskAcceptanceService` | Risk acceptances and their expiry |
| `EvidenceService` | `IEvidenceService` | Evidence packs and their export |
| `EmulatorService` | `IEmulatorService` | Emulator scenarios (fact overlays) |
| `ApproverGrantService` | `IApproverGrantService` | Temporary approvers (preview) |
| `SetupStatusService` | `ISetupStatusService` | Role counts for the home's setup stages |

### REST API

Base route: `api/security-posture`. Main groups: `summary`, `coverage`, `assessments`, `findings`, `changes`, `risk-acceptances`, `controls`, `sources`, `packs`, `rules`, `facts`, `advisories`, `evidence`, `profile`, `emulator`, `ux`. See [REST API and events](docs/api.md) for every endpoint and its permission.

## Documentation

* [Getting started](docs/getting-started.md)
* [Configuration](docs/configuration.md)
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

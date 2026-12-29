# Authoring rules

Controls are written in rule packs: versioned YAML (or JSON) documents in the **VC Rule Pack v1** format. A control reads the installation's facts with a CEL expression that returns `true` when the installation is fine. Packs hold data only: they can't add code, fact areas or fix actions.

The JSON Schema is in [rules/schema/rule-pack.schema.json](../rules/schema/rule-pack.schema.json). Examples: [rules/packs/vc-best-practices.yaml](../rules/packs/vc-best-practices.yaml) (Virto's controls) and [rules/packs/org-example.yaml](../rules/packs/org-example.yaml) (an organization's controls).

## Pack format

```yaml
apiVersion: securityposture.virtocommerce.com/v1
kind: RulePack
metadata:
  id: acme-policies          # lower case, digits and dashes
  version: 1.0.0             # must grow with every release
  publisher: Acme Retail
  title: Acme security policies
controls:
  - id: ACME-001
    title: No API key belongs to an administrator
    description: Why it matters, in one or two sentences.
    category: ApiIntegrations
    severity: high
    frameworks:
      - { framework: pci-dss-4.0.1, ref: "8.6.3" }
    appliesTo: { asset: apiKey }
    parameters: { }
    check:
      facts: [apiKeys]
      cel: '!item.ownerIsAdministrator'
    remediation:
      kind: guided
      guidance: Issue the key to a service user with only the permissions the integration needs.
    references: []
```

The module checks on import:

* `apiVersion` is `securityposture.virtocommerce.com/v1` and `kind` is `RulePack`;
* `metadata.id` and `metadata.version` are set;
* every control has an id, unique in the pack;
* `appliesTo.asset` is one the module supports (see below);
* every control except advisory checks has `check.cel`;
* `remediation.action.type`, when set, is one of the built-in actions.

A pack that fails is not stored; the source status shows the error. Validate with the JSON Schema in your CI as well: it also checks ids, categories and severities. Note that the schema lists more assets (`user`, `role`, `module`) and one more action (`disableMcpTool`) than this module version accepts.

## Control fields

| Field | Values | Notes |
|---|---|---|
| `id` | `PREFIX-NNN` | Stable forever: findings are keyed by control id. Virto uses `VC-`; use your own prefix |
| `title` | Text, up to 120 characters | State the good state: "Passwords have at least 12 characters" |
| `description` | Text | Why it matters; shown on the finding |
| `category` | `IdentityAccess`, `SessionsTokens`, `ApiIntegrations`, `AiAgents`, `DataProtection`, `ApplicationHardening`, `ModulesSupplyChain`, `MonitoringAudit`, `StorefrontXapi`, `Hosting` | Groups the score |
| `severity` | `critical`, `high`, `medium`, `low`, `from-advisory` | `from-advisory` only for advisory checks. An unknown value counts as `medium` |
| `frameworks` | `{ framework, ref }` | Compliance mapping, see below |
| `appliesTo.asset` | `installation`, `store`, `apiKey`, `oauthApp`, `package` | What one result is about |
| `appliesTo.environments` | List, for example `[Production]` | Evaluate only in these environments; elsewhere the control is not applicable |
| `appliesTo.whenModule` | Module id | Evaluate only when the module is installed |
| `appliesTo.match` | `{ storeId: <id> }` | Limit a `store` control to one store |
| `parameters` | Map | Thresholds the expression reads as `params.*`; the profile can override them |
| `check.facts` | List of fact areas | The areas the expression reads. Evidence on the finding is taken from these areas |
| `check.cel` | CEL | Returns `true` when the control passes |
| `check.offenders` | CEL | Optional. Returns the names of the failing items of a list check; shown as evidence `failing` (at most 20) |
| `check.kind` | `advisory` | Package check done by the advisory matcher instead of CEL. See [Vulnerability scanning](vulnerability-scanning.md) |
| `remediation.kind` | `automatic`, `guided`, `hosting` | See below |
| `remediation.guidance` | Text | How to fix it |
| `remediation.risk` | Text | What can go wrong when the fix is applied; shown to the approver |
| `remediation.requiresModule` | Module id | Informational |
| `remediation.action` | Object | Only for `automatic` |
| `references` | URLs | Further reading |
| `problem` | Text | The title of a finding: what is wrong, where `title` says what is right ("Swagger UI is open in Production" for "Swagger UI is off in Production"). `{asset}` stands for the asset's name, for example `API key "{asset}" is old or unused`. Up to 256 characters. Optional: without it a finding takes `title` |
| `impact` | `none`, `admins`, `everyone` | Whom the fix affects: nobody notices, backoffice users, or every user (customers too). Shown next to the fix on the home. Optional |
| `worseWith` | List of `{ control, text }` | Open findings of these controls together with this one are worse than each alone. `text` (up to 512 characters) says why; the home lists such pairs first. A control can't name itself |

## Assets

| Asset | One result per | `item` holds | Asset key |
|---|---|---|---|
| `installation` | the installation | `null` | `installation` |
| `store` | store (Store module installed) | `id`, `name`, `settings` | store id |
| `apiKey` | active API key | `id`, `name`, `userName`, `ageDays`, `daysSinceLastUse`, `ownerIsAdministrator` | key id |
| `oauthApp` | OAuth application | see note | application id |
| `package` | package (advisory checks) | `name`, `version`, `module`, `source`, `otherVersions` | package name |

When the list for an asset is empty, the control has no results and doesn't count in the score.

## Facts

The expression sees these variables: one per fact area, `item` (the current asset) and `params`. An area that is not collected is an empty map. An area whose provider failed holds `{ error: "<message>" }`.

| Area | Fields |
|---|---|
| `installation` | `environment`, `platformVersion`, `allowedHosts`, `forwardedHeaders` |
| `configuration` | `swaggerEnabled`, `graphQLPlaygroundEnabled`, `crudMaxResultWindow`, `graphQLComplexityValidationEnabled`, `graphQLMaxDepth`, `graphQLMaxComplexity`, `refreshProbingFolderOnStart`, `allowInsecureHttp`, `demoCredentialsSet`, `privateKeyPasswordIsDefault`, `redisConfigured` |
| `identity` | `passwordLoginEnabled`; `password.requiredLength`, `.requireDigit`, `.requireNonAlphanumeric`, `.history`, `.maxAgeDays`; `lockout.maxFailedAttempts`, `.durationMinutes`, `.autoLockInactive` (the Account Lockout module is installed, its job is on and Administrator and Manager have the mode `Lock` with a policy the module applies; store overrides are not read), `.inactiveDays` (the longer of their days without sign-in until lock; 0 when `autoLockInactive` is false); `seededAdmin.exists`, `.passwordChanged`; `administratorCount`, `backofficeUsers`, `backofficeLockoutDisabled`, `inactiveBackofficeUsers90`, `users`; `securityRoles.officers` (active users who hold `security-posture:manage` through a role; administrators are not counted), `.approvers` (the same for `security-posture:approve`), `.separateApprover` (an approver other than an officer exists), `.rolesWithManageAndApprove` (roles that hold both) |
| `sessions` | `cookieIdleMinutes`, `slidingExpiration`, `accessTokenMinutes`, `refreshTokenDays`, `persistentTokenValidation` |
| `settings` | `global["<setting name>"]`: value of every registered global setting; `secretsSet["<name>"]`: `true` when a secret setting has a value |
| `modules` | Map of installed module id → version, for example `"VirtoCommerce.MFA" in modules` |
| `packages` | List of packages, see [Vulnerability scanning](vulnerability-scanning.md) |
| `apiKeys` | List of active API keys (fields as in the asset table) |
| `signIns` | `available`, `failed`, `succeeded` (counts in the sign-in log) |
| `endpoints` | `docs`, `graphQLPlayground`, `health`: each `{ status, probed }` from a request to the installation itself |
| `oauth` | `clientIdMetadataDocuments.enabled`, `.allowedHosts`; `dynamicRegistration` |
| `data` | `secureSettingsMasked` (the API returns a mask instead of secret setting values: platform 3.1119.0 and later, Stable 16 from 3.1076.33), `secureSettingsEncrypted` (always `false`: no platform version encrypts them at rest yet), `dataProtectionKeysShared` |
| `stores` | List of stores (first 200) with `settings` `MultiFactorAuthentication.StoreMode`, `Stores.EmailVerificationEnabled`, `Stores.EmailVerificationRequired` |
| `mcp` | `installed`, `tools[]` with `name`, `readOnly`, `destructive`, `requiresApproval` (`McpRequiresApproval` or `McpRequiresConfirmation`), `enabled` (on in at least one scope that serves it, as Agent activity switches it per scope). Only the tools approval applies to: approval tools (`reject_pending_change`) and tools served only in scopes without approvers other than admin (buyer scopes such as `ucp`) are left out. MCP module installed |
| `oauthApps` | OAuth applications: `id`, `name`, `grantTypes`, `isAdministrator` (a `client_credentials` application signs in with the Administrator role), `requirePkce`, `clientType` |

Numbers are 64-bit integers or doubles, so compare with numbers (`>= 365`), not strings. `GET /api/security-posture/facts` returns the current snapshot: read it before writing an expression.

## CEL

The module evaluates [CEL](https://cel.dev) with the Celly library. Useful forms:

```text
identity.password.requiredLength >= params.minLength
"VirtoCommerce.MFA" in modules && settings.global["MultiFactorAuthentication.Enabled"] == true
item.settings["MultiFactorAuthentication.StoreMode"] in ["Enabled", "AdminManaged"]
mcp.tools.all(t, t.readOnly || t.requiresApproval || !t.enabled)
size(oauth.clientIdMetadataDocuments.allowedHosts) > 0
```

Outcomes:

| Expression returns | Outcome |
|---|---|
| `true` | Pass |
| `false` | Fail: a finding opens |
| anything else, or an exception | Error: no finding; the assessment ends as `CompletedWithErrors` |

Expressions are compiled once and cached. They have no side effects and see only the snapshot.

## Severities and score

| Severity | Points | Default days to fix |
|---|---|---|
| `critical` | 10 | 7 |
| `high` | 5 | 30 |
| `medium` | 2 | 90 |
| `low` | 1 | 180 |

The profile can change a control's severity and the days to fix. See [Configuration](configuration.md#score).

## Framework mapping

`frameworks` maps a control to requirements, for example `{ framework: pci-dss-4.0.1, ref: "8.4.1" }`. The Compliance screen and evidence packs group controls by these ids. The module has display names for `pci-dss-4.0.1`, `owasp-asvs-5.0` and `owasp-api-2023`; other ids are shown as written. A requirement is `Failing` when one of its controls has an open finding, `Accepted` when the remaining findings are risk-accepted, and `Passing` otherwise.

Every coverage and evidence pack says the mapping is not verified by an assessor. The references in the built-in pack are proposals; check them before relying on them in an audit.

## Remediation kinds

| Kind | Meaning | In the UI |
|---|---|---|
| `automatic` | The module can fix it with a built-in action after approval | **Request fix** with a before/after preview |
| `guided` | A person fixes it in the back office | Guidance text |
| `hosting` | A fix in the hosting configuration (environment variables, `appsettings`) | Guidance text |

Built-in actions for `automatic`:

| `action.type` | Fields | What the approved fix does | Rollback |
|---|---|---|---|
| `setSetting` | `name`, `value` | Sets a global setting | Writes the previous value |
| `setObjectSetting` | `objectType`, `name`, `value` | Sets the setting on the finding's asset, for example a store | Writes the previous value |
| `deactivateApiKey` | — | Deactivates the API key of the finding | Activates it again |
| `lockUser` | — | Locks the user whose id is the finding's asset key | Unlocks |

Before applying a setting, the module checks that the current value is still the value shown in the request. If someone changed it in between, the fix fails and nothing is overwritten. After applying, an assessment runs; when the finding resolves, the change becomes `Verified`.

## Organization packs and Virto packs

| | Virto packs | Organization packs |
|---|---|---|
| Id prefix | `VC-` | Your own, for example `ACME-` |
| Published by | Virto (built in, `VirtoCommerce/` GitHub repository, Virto's own feeds) | The partner or the customer (their GitHub repository, local folder) |
| Change Virto's controls | — | Not by editing them: use the profile to disable a control or change its severity and thresholds |

If two active packs define the same control id, the one from the source with the higher `priority` wins. Organization packs can't replace Virto's controls: a `VC-` control (and a `VC-` guard rule) is taken only from the built-in source, Virto's own feeds (`virto-public`; `virto-private` with a trusted key from the configuration) or a GitHub repository in the `VirtoCommerce/` organization, and is skipped (with a warning in the log and a note in the diff) in a pack from any other source. To change a Virto check, disable the Virto control in the profile and add your own.

## Custom rules in the back office

People with `security-posture:manage` can write single rules without a repository: in **Security › Rules**, with `POST /api/security-posture/rules/custom`, or with the MCP tool `draft_custom_rule`.

* The id starts with `CUSTOM-`.
* The expression must compile.
* Each save stages a new patch version of the pack `custom-rules` (`1.0.0`, `1.0.1`, ...).
* Another person activates it: the author can't activate their own custom rule. The same holds for packs from any other source: the person who configured the source can't activate them.

Custom rules are guided rules: they can't carry an automatic action.

## Publish a pack to a GitHub repository

Layout (the module's `rules/` folder is a template):

```
index.json
packs/acme-policies.yaml
advisories/osv/ACME-2027-0001.json     optional
```

`index.json`:

```json
{
  "schema": "securityposture.virtocommerce.com/index/v1",
  "publisher": "Acme Retail",
  "packs": ["packs/acme-policies.yaml"],
  "advisories": []
}
```

The module reads only `packs` and `advisories`. To release:

1. Change the pack and raise `metadata.version`. An installation ignores a changed file that keeps its version and rejects a version that is not newer than the active one.
2. Test it (below).
3. Merge. Installations that use the repository as a `GitHubRepository` source stage the new version at their next check (hourly by default) and show it in **Rules › Updates** with its dry-run diff.

See [rules/PUBLISHING.md](../rules/PUBLISHING.md) for Virto's own process, advisories and the signed feed, and [Rule and advisory sources](rule-sources.md#githubrepository) for the token.

## Test a rule

1. **Against the live installation.** `POST /api/security-posture/rules/test` with `{ "cel": "...", "asset": "installation" }` (or `store`, `apiKey`, ...) returns whether it compiles and the outcome for each asset. It needs only `security-posture:read` and changes nothing. While an emulator scenario runs, it uses the scenario's facts.
2. **Against a fact snapshot, offline.** Save a snapshot from `GET /api/security-posture/facts`, or write one like `rules/facts/*.json`, and run:

   ```powershell
   dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-default-production.json
   ```

   The runner evaluates every pack in the folder with the profile in `rules/profiles/`, matches packages against `advisories/osv/`, verifies the example feed, and compares the result with `rules/expected/<snapshot>.json`. It exits with 1 when the result differs. After reviewing a change, run it with `--update-expected`.
3. **Before activation.** A staged version shows how many findings would open and close and the score before and after.
4. **In the emulator.** Start a scenario that has the problem the rule looks for and check that the rule fails. See [Lab and demo](lab-and-demo.md).

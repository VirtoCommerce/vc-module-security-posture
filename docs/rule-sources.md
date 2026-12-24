# Rule and advisory sources

A source is where the module gets rule packs (controls) or security advisories (known vulnerable package versions). Sources are managed in **Security › Rules › Sources** or with the `sources` endpoints of the [REST API](api.md). Changing sources needs `security-posture:manage`.

## Source kinds

| Kind | Gives | Location | Path | Ref | Token |
|---|---|---|---|---|---|
| `Builtin` | The pack `vc-best-practices` shipped inside the module | — | — | — | — |
| `LocalFolder` | Packs and OSV advisories from a folder on the platform server | Folder path | — | — | — |
| `Feed` | Packs and OSV advisories from a signed feed | `https://` URL or folder path | — | Trusted key id or fingerprint | SAS token (query string), optional |
| `GitHubRepository` | Packs and OSV advisories listed in an `index.json` | `owner/repository` | Folder of `index.json` | Branch, tag or commit | Optional |
| `GitHubAdvisories` | Advisories from the GitHub Advisory Database (NuGet) | — | — | — | Optional |
| `Osv` | Advisories from OSV (NuGet ecosystem) | API base URL, default `https://api.osv.dev` | — | — | — |
| `Kev` | CISA Known Exploited Vulnerabilities: marks advisories as exploited | URL or file path, default the CISA catalog | — | — | — |

Common fields:

| Field | What it does |
|---|---|
| `name` | Required. Shown in the list and on staged pack versions |
| `enabled` | Disabled sources are not checked by the scheduled job |
| `autoActivate` | New pack versions from this source are activated without review. Applies to Virto's own feeds only: `virto-public`, and `virto-private` once a trusted key is configured. On any other source, a feed a person added included, it is ignored, versions are staged for a second person and the source status says "Auto-activation applies to Virto's own feeds only": one person who can add a source could otherwise sign a feed of their own and change the rules alone. See [Staging](#how-rule-updates-are-staged) |
| `priority` | When two active packs define the same control id, the control from the source with the higher priority wins. The built-in source has 100, **Custom rules** 200 |
| `token` | Write-only. Send a value to set it, an empty string to clear it, or leave it out to keep it. The API returns only `hasToken` |

### Builtin

Created on first start, with priority 100. It can be turned off but not changed or deleted. Its pack is activated automatically, so a module upgrade brings its new controls with it.

### Custom rules

Also created on first start, with priority 200. It holds the organization's own controls written in the back office or by an agent (`CUSTOM-…` ids). It is never checked; each saved rule stages a new version of the pack `custom-rules`. See [Authoring rules › Custom rules](authoring-rules.md#custom-rules-in-the-back-office).

### LocalFolder

Reads, on the platform server:

* `*.yaml` and `*.yml` files from `<folder>/packs/`, or from `<folder>` itself when there is no `packs` subfolder;
* `*.json` OSV records from `<folder>/advisories/osv/`.

In a multi-instance deployment the folder must exist on the instance that runs the check (any instance can run the job). Use a shared volume or a feed.

### Feed

A signed feed with the TUF role files `root.json`, `timestamp.json`, `snapshot.json` and `targets.json`, each with a detached signature `<file>.sig` (ECDSA P-256, SHA-256, base64 DER), and the files under `targets/`. The module:

1. reads the key from `root.json` and, when `ref` is set, refuses a feed signed with another key id;
2. verifies the signature and the expiry of each role file;
3. checks that `snapshot.json` matches the hash in `timestamp.json` and `targets.json` matches the hash in `snapshot.json`;
4. downloads each target and checks its SHA-256; `targets/packs/*` are rule packs, `targets/advisories/*` are OSV records.

Any failure imports nothing. Set `ref` to the key you trust: its key id (16 hex characters) or its full fingerprint (SHA-256 of the public key PEM, 64 hex characters). The key id `root.json` names must be the start of the fingerprint of the key it carries, so a feed host can't put its own key under a trusted id. Without `ref`, any key the feed names is accepted. The feed must be re-signed before `timestamp.json` expires. Feeds are built with `tools/build-feed.mjs` in `VirtoCommerce/vc-security-advisories`; see [rules/PUBLISHING.md](../rules/PUBLISHING.md).

**Token.** A feed's token is a SAS (Azure Blob Storage): it is sent as the query string of every request. Enter the query string (`sv=…&sig=…`, with or without `?`) or the whole SAS URL; a whole URL replaces the location's address. A SAS URL pasted into the location is split on save: the address stays in the location, the query string becomes the token. The token is stored encrypted (ASP.NET Core Data Protection), never returned by the API (only `hasToken`), and never written to the source status: an error says "the feed refused the token (403)", not the URL. The platform's HTTP client logs replace the query string with `*` (.NET 9 and later), unless `System.Net.Http.DisableUriRedaction` is turned on.

### Virto's feeds

Every installation has two system `Feed` sources. They can be turned off and edited, but not deleted or changed to another kind. What makes them trusted comes from the server configuration only: the public feed's address (`SecurityPosture:Feeds:PublicUrl`, else the default) and the trusted key of both (`SecurityPosture:Feeds:TrustedKey`) can't be changed through the API, and a value set by an earlier build is replaced on start. The private feed's address comes with the customer's SAS URL. Only these feeds (the private one with a trusted key), the built-in pack and `VirtoCommerce/` GitHub repositories may define `VC-` controls and `VC-` guard rules and activate versions without review.

| Source | Id | Gives | Address | Token |
|---|---|---|---|---|
| **Virto Commerce rules (public)** | `virto-public` | Virto's rule packs (`vc-best-practices`, `vc-guard`), newer than the ones built into the module | `SecurityPosture:Feeds:PublicUrl`, default `https://vcsecurityfeeds.z13.web.core.windows.net/v1/` | none |
| **Virto Commerce security advisories (customers)** | `virto-private` | Virto security advisories (VCSA): which platform and module release fixes a vulnerability on each release line, and customer-only packs | no default: the customer's SAS URL carries it (each customer has a container of their own), or `SecurityPosture:Feeds:PrivateUrl` | the customer's SAS URL |

The private feed is off and shows **Needs a token** until a token is there; with a token that is only a query string and no `PrivateUrl`, it shows that it needs the address and reads nothing. The SAS URL is a secret; it is never kept in plain text, in platform settings or in a response of the API.

**Recommended: a secret in the configuration.** Put the whole SAS URL Virto Commerce gave you (`https://<account>.blob.core.windows.net/cust-<code>/?sv=…&sig=…`) in `SecurityPosture:Feeds:PrivateSasToken` through a secret store, and restart. It turns the source on at start (unless a person has set the source up since) and wins over a token entered in the back office, so it is rotated in one place.

| Where the platform runs | How |
|---|---|
| Any host, container, Kubernetes | Environment variable `SecurityPosture__Feeds__PrivateSasToken` from the secret store (Kubernetes `secretKeyRef`, Docker secret, CI/CD secret). With a token that is only the query string, also the address: `SecurityPosture__Feeds__PrivateUrl` |
| Azure App Service | App setting `SecurityPosture__Feeds__PrivateSasToken` = `@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/vc-private-feed-sas/)` (a Key Vault reference; the app's managed identity needs **Key Vault Secrets User**) |
| Azure Key Vault as a configuration provider | Where the host adds `AddAzureKeyVault` to the configuration, a secret named `SecurityPosture--Feeds--PrivateSasToken` (`--` becomes `:`) |
| Development | `dotnet user-secrets` or a local `appsettings.Development.json` that isn't committed |

```bash
az keyvault secret set --vault-name <vault> --name vc-private-feed-sas --value '<SAS from Virto Commerce>'
az webapp config appsettings set -g <rg> -n <app> --settings \
  "SecurityPosture__Feeds__PrivateSasToken=@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/vc-private-feed-sas/)"
```

**Or in the back office.** **Security › Rules › Sources › Virto Commerce security advisories (customers) › Enter token**, paste the whole SAS URL, **Save and check**; entering it turns the source on. The field is write-only, like every source token: the value is encrypted with ASP.NET Core Data Protection (purpose `VirtoCommerce.SecurityPosture.RuleSourceToken`) before it is stored in the `RuleSources` table, the API returns only `hasToken`, and it is decrypted only to read the feed. On a multi-instance platform the Data Protection keys must be shared (they are in the platform's standard setup), or another instance can't decrypt it. A token from the configuration shows as saved too; its value is never returned.

Without a token the private feed is never requested. When the token expires or is revoked, the check fails with "The feed refused the token (403 Forbidden)"; ask Virto Commerce for a new one.

Both feeds are signed with Virto's key, whose fingerprint is built into the module (`VirtoFeeds.DefaultTrustedKey`, key id `07d96f61b43f875a`) and written into the `ref` of both sources on start; `SecurityPosture:Feeds:TrustedKey` replaces it for a mirror signed with another key; see [Configuration](configuration.md#configuration-keys). New pack versions from the public feed are staged for review like any other source unless `autoActivate` is turned on.

Earlier builds had a `GitHubRepository` system source `virto-advisories` that read `VirtoCommerce/vc-security-advisories` on GitHub. That repository is private now: on start the module removes that source, moves its pack versions to `virto-public` (an active version stays active) and drops its advisories (the private feed brings them back).

### GitHubRepository

Reads `index.json` from `<path>/index.json` of the repository at `ref` (the default branch when `ref` is empty), then each file it lists:

```json
{ "packs": ["packs/vc-best-practices.yaml"], "advisories": ["advisories/osv/VCSA-2027-0001.json"] }
```

Paths in `index.json` are relative to `path`. Without a token the files are read from `raw.githubusercontent.com`, which has no API rate limit; with a token, through the GitHub contents API (`api.github.com`). Each check makes one request for `index.json` and one per listed file.

| Repository | Token |
|---|---|
| Public | Not needed |
| Private | A fine-grained personal access token with **Contents: Read-only** on that repository, or a classic token with `repo` |

The module's own `rules/` folder has this layout: location `VirtoCommerce/vc-module-security-posture`, path `rules`, once that folder is on the branch you name in `ref`.

### GitHubAdvisories

Queries `https://api.github.com/advisories?ecosystem=nuget` for the names of the packages the installation runs, 25 names per request, up to 100 advisories per request. Package names starting with `runtime.` are skipped. Every check replaces the advisories this source stored before.

A token is optional. Reading public advisories needs no scope; a fine-grained token with no permissions is enough. Without a token, a large installation can hit GitHub's limit of 60 requests per hour; the check then fails with "add a token to raise the rate limit".

### Osv

Sends every package version the installation has (the running version and other versions modules ship) to `<location>/v1/querybatch`, 500 per request, then reads the details of up to 200 matching vulnerabilities from `<location>/v1/vulns/{id}`. Every check replaces the advisories this source stored before. Set `location` to an OSV-compatible mirror if `api.osv.dev` is not reachable.

### Kev

Reads the CISA KEV JSON (`vulnerabilities[].cveID`) from a URL or a file on the server. It adds no advisories: it marks stored advisories as exploited when one of their aliases is a listed CVE, and removes the mark when it is no longer listed. A finding records `exploited` when it opens with an exploited advisory, and `GET /api/security-posture/advisories` shows the current mark.

## Affected versions

An OSV record can list several ranges for a package, and a range's events can open and close several intervals (`introduced` 1.0, `fixed` 1.2, `introduced` 2.0, `fixed` 2.1.3). Each interval is stored as its own advisory row, so every affected version matches; `GIT` ranges (commits) are skipped. A `last_affected` bound has no inclusive form in the module, so that interval is kept open: versions after it are reported too. Several GitHub vulnerability entries for one package are kept the same way.

## Severity of advisories

OSV and GitHub severities map to the module's: `critical` → Critical, `high` → High, `moderate` or `medium` → Medium, `low` → Low. An advisory without a severity is treated as High.

## How rule updates are staged

Every check stages the packs it found:

| Case | Result |
|---|---|
| The pack is not valid | Not stored; the source status says why |
| The same pack id and version from this source is already known, same content | Nothing happens |
| Same pack id and version, different content | Ignored with a message: publish a new version number |
| The version is not newer than the active version of that pack id | Stored as `Rejected` |
| Otherwise | Stored as `Staged`, with a diff; older staged versions of the pack become `Superseded` |

The diff of a staged version lists the controls added, changed (and what changed: title, description, severity, category, check, parameters, scope, fix, framework mapping) and removed, and a **dry run**: both the active and the staged version are evaluated on the current facts, giving the score before and after and the number of findings that would open and close. Advisory checks are not part of the dry run.

A staged version waits in **Security › Rules › Updates** until a person with `security-posture:manage` other than the one who configured its source (the last person who saved it) — and, for a custom rule, other than its author:

* **activates** it: the previous active version becomes `Superseded`, older waiting versions are superseded, the control cache is cleared on every platform instance (in a scaled-out platform through its Redis cache synchronization), an assessment runs (trigger `rule-pack`) and `RulePackActivatedEvent` is published; or
* **dismisses** it with a reason (state `Dismissed`).

The person who configured a source is refused with "You configured this source; another person must activate its packs." Versions from the built-in source, and from a `Feed` source with `autoActivate`, are activated right after staging. An agent can ask to activate a version with the MCP tool `activate_rule_pack`; the MCP module holds that call until a second person approves it.

Only Virto's own sources can define `VC-` controls: the built-in source, a `Feed` source, and a `GitHubRepository` source whose location is in the `VirtoCommerce/` organization. A `VC-` control in a pack from any other source is ignored: the diff and the source status say so, and the platform log has a warning when it is skipped.

Versions are compared part by part (`2026.12.3` < `2027.01.1`, `1.2.0` < `1.10.0`); prerelease labels are compared as text.

## Checking a source

* **Check** (`POST /api/security-posture/sources/{id}/check`) reads the source now. The result is stored in `lastStatus`, `lastCheckedDate` and `lastCheckSucceeded`.
* The job `SecurityPosture.FeedCheck` checks every enabled source except **Custom rules** on `SecurityPosture.Rules.FeedCheck.Cron` (hourly by default).
* Errors are shown in the source status: a missing folder, a 404 with a hint about the branch and the token, 401/403 from GitHub, a broken feed signature, a feed that refused its SAS token. The private Virto feed without a token isn't requested; its status says **Needs a token**.

## Deleting a source

Deleting a source removes its pack versions, **including the active ones**, and its advisories. Its controls disappear at the next assessment and their open findings are not resolved automatically. To stop using a source but keep its active rules, turn it off instead. System sources can't be deleted.

## Offline and air-gapped installations

The module works without internet access:

1. **Rules.** The built-in pack needs nothing. For newer Virto packs, mirror Virto's feeds on an internal web server or folder (a mirrored feed keeps its signatures) and point `virto-public` and `virto-private` at the mirror with `SecurityPosture:Feeds:PublicUrl` and `PrivateUrl`, with `SecurityPosture:Feeds:TrustedKey` set: only these system feeds may bring `VC-` controls and activate them without review, and the public feed's address can't be edited through the API. For organization packs, use a `LocalFolder` source (a folder synced by your deployment) or a `Feed` source of your own; their `VC-` controls are skipped and new versions wait for a second person. Or turn the Virto feeds off.
2. **Advisories.**
   * Put OSV JSON records in `<folder>/advisories/osv/` of a `LocalFolder` source; or include them in the feed.
   * Or point an `Osv` source at an internal OSV-compatible API.
   * Point a `Kev` source at a copy of the KEV JSON file on the server.
3. **Turn off what can't connect.** `GitHubRepository` and `GitHubAdvisories` need `api.github.com`, Virto's feeds their addresses; don't add them, or turn them off.
4. **Endpoint probe.** It calls the installation itself; set `SecurityPosture:SelfUrl` if the listening address is not reachable from the process.

Advisories from a local folder or a feed are added and updated; they are not removed when a file disappears. Delete and recreate the source to start over.

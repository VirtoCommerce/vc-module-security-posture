# Publishing Virto's security rules and advisories

Installations get Virto's rules and advisories from two signed feeds in Azure Blob Storage, never from GitHub. The repositories behind them are private.

| Feed | System source | Who reads it | What it carries | Built from |
|---|---|---|---|---|
| Public | `virto-public` "Virto Commerce rules (public)" | Everyone, anonymously, on `https://vcsecurityfeeds.z13.web.core.windows.net/v1/` | `vc-best-practices.yaml`, `vc-guard.yaml` | this folder: `rules/packs/` |
| Private | `virto-private` "Virto Commerce security advisories (customers)" | Customers, each with the SAS URL of their own container | every Virto security advisory (VCSA, OSV format), customer-only packs | `VirtoCommerce/vc-security-advisories`: `advisories/osv/`, `packs/` |

OSV.dev and CISA KEV stay third-party sources read directly.

## One source of truth for the public packs

`rules/packs/` in this repository is where Virto's public packs are written and tested (`RulePackRunner`, `expected/`), and the module embeds the same files (`src/VirtoCommerce.SecurityPosture.Data/Rules/`) as the offline fallback. The publish workflow of `vc-security-advisories` checks this repository out at `RULES_REF` (default `main`, the released branch) and signs `rules/packs/vc-best-practices.yaml` and `rules/packs/vc-guard.yaml` into the public feed. No copy of them is kept in `vc-security-advisories`.

## Release a new rule version

1. Change the pack in `rules/packs/` and raise `metadata.version` (calendar versioning: `2027.01.1`). Installations refuse a version that is not newer than the active one, and ignore a changed file that keeps its version.
2. Run the checks: `dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-default-production.json` and the hardened snapshot; update `expected/` only after reviewing the difference.
3. Copy the pack into `src/VirtoCommerce.SecurityPosture.Data/Rules/`, so the module release embeds it too.
4. Merge and release the module (the change reaches `main`). The next run of **Publish signed feeds** in `vc-security-advisories` (daily, or run it by hand) publishes it. Installations check the feed every hour; the new version waits in **Rules › Updates** with its dry-run diff until an administrator activates it, unless the source is set to activate automatically.

A pack that needs facts only a newer module collects must not reach the public feed before that module is released: that is why the workflow reads `main`, not `dev`.

## Publish a security advisory

In `VirtoCommerce/vc-security-advisories`: **Register advisory** (or `/register-advisory` in Claude Code) writes the OSV record and opens a pull request; merging it publishes the private feed. See that repository's README.

## Signing and trust

Both feeds are signed with one ECDSA P-256 key (`FEED_SIGNING_KEY` in `vc-security-advisories`). `tools/build-feed.mjs` prints its key id and fingerprint; installations pin it with `SecurityPosture:Feeds:TrustedKey`, and the module's default (`VirtoFeeds.DefaultTrustedKey`) is the production key's fingerprint (key id `07d96f61b43f875a`, generated 2026-12-24). A new key needs a module release: until installations update, they refuse feeds signed with it. The public key itself is in every feed's `root.json`; the module checks that it is the key the trusted id names.

## Hosting

Azure Blob Storage: the public feed in the static website container (`$web/v1/`), served on `https://vcsecurityfeeds.z13.web.core.windows.net/v1/`, the private feed in a container per customer (`cust-<code>`, no anonymous access), read with that customer's SAS URL. Step-by-step setup, SAS issue and revocation, and the verification checklist: `docs/azure-blob-setup.md` in `vc-security-advisories`.

## Your own packs

An organization publishes its own packs in a repository with the layout of this folder (`index.json`, `packs/`, `advisories/osv/`) and adds it as a **GitHub repository** or **Local folder** source; see [docs/rule-sources.md](../docs/rule-sources.md).

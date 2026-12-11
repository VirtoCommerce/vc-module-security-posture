# Publishing Virto's security rules

This folder is the template of the repository Virto publishes for Security Posture, for example `VirtoCommerce/security-posture-rules`. Installations add it in **Security › Rules › Sources › Add source › GitHub repository**; nothing else is needed.

## Repository layout

```
index.json                      packs and advisories this repository publishes
packs/vc-best-practices.yaml    VC Rule Pack v1 (YAML)
advisories/osv/*.json           Virto security advisories in OSV format (NuGet ecosystem)
schema/rule-pack.schema.json    JSON Schema of a rule pack
feeds/virto-public/             optional signed feed (TUF roles) for installations that use a feed instead of GitHub
```

`index.json`:

```json
{ "packs": ["packs/vc-best-practices.yaml"], "advisories": ["advisories/osv/VCSA-2027-0001.json"] }
```

## Release a new rule version

1. Change `packs/vc-best-practices.yaml` and raise `metadata.version` (calendar versioning: `2027.01.1`). Installations refuse a version that is not newer than the active one, and ignore a changed file that keeps its version.
2. Run the checks: `dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-default-production.json` and the hardened snapshot; update `expected/` only after reviewing the difference.
3. Copy the pack into the module (`src/VirtoCommerce.SecurityPosture.Data/Rules/`) when the module is released, so offline installations get it too.
4. Merge. Installations check the repository every hour; the new version waits in **Rules › Updates** with its dry-run diff until an administrator activates it, unless the source is set to activate automatically.

## Publish a security advisory

1. Add `advisories/osv/VCSA-YYYY-NNNN.json` in OSV format: `affected[].package` with ecosystem `NuGet` and the module's package name (for example `VirtoCommerce.CatalogModule.Core`), and `ranges` with `introduced` and `fixed`.
2. List it in `index.json`.
3. Advisories are data only: installations import them automatically and open a finding where an installed version is affected.
4. Publish the same advisory as CSAF 2.0 for customers' own tools (provider metadata at `/.well-known/csaf/provider-metadata.json` on a Virto domain) and to the GitHub Advisory Database, so `dotnet list package --vulnerable` reports it too.

## Embargoed advisories

Keep them in a private repository with the same layout. Licensed customers add it as a GitHub repository source with a fine-grained token that can read its contents; the token is stored encrypted with ASP.NET Core Data Protection and never returned by the API.

## Signed feed (optional)

For installations that can't reach GitHub, publish `feeds/virto-public` on a CDN. Build it with `node rules/tools/build-feed.mjs <private-key.pem>`. Production keys: an offline root key and an online timestamp key; the key in this folder is a development key.

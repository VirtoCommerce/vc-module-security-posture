# Rules: local examples

Design-time examples of how Security Posture gets its knowledge. Nothing here is hosted yet: every source points to a local file until the feed hosting is decided. The design is described in the [Security Posture Solution Design](https://claude.ai/artifact/K3Uq6m89d8qNNmqc8fiGGe) page, section 2b.

| Folder | What it holds | Format |
|---|---|---|
| `packs/` | `vc-best-practices.yaml` (Virto's controls), `org-example.yaml` (an organization's own controls) | VC Rule Pack v1, YAML |
| `profiles/` | `vc-recommended-production.yaml`: which packs apply, overrides, SLA | VC Profile v1, YAML |
| `facts/` | Two made-up fact snapshots: default settings and hardened settings | JSON, facts schema 1.0 |
| `advisories/osv/` | A fictional advisory for a Virto NuGet package | [OSV](https://ossf.github.io/osv-schema/) 1.6 |
| `advisories/kev/` | Trimmed shape of the CISA KEV catalog, fictional entry | CISA KEV JSON |
| `sources/` | The sources of one installation, with today's local locations and the future ones | JSON |
| `feeds/virto-public/` | A signed feed built from the packs and advisories | TUF roles, ECDSA P-256 detached signatures |
| `schema/` | JSON Schema of a rule pack | JSON Schema 2020-12 |
| `expected/` | Reviewed outcome of each fact snapshot, used as a test | JSON |
| `tools/` | `build-feed.mjs` signs the feed; `RulePackRunner` evaluates the rules | Node.js, .NET 10 |

## Run the rules

```powershell
dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-default-production.json
dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-hardened-production.json
```

The runner verifies the feed (signatures, expiry, hashes), applies the profile, evaluates every CEL expression with [Celly](https://github.com/bsidio/celly) (Apache-2.0), matches packages against the OSV advisories, and compares the result with `expected/`. It exits with 1 when the result differs. After a reviewed change to a pack or a snapshot, add `--update-expected`.

## Rebuild the feed

```powershell
node rules/tools/build-feed.mjs <path-to-dev-private-key.pem>
```

The key in `feeds/virto-public/root.json` is a development key. Its private half is not in the repository; generate a new P-256 key to rebuild. A production feed uses an offline root key and a separate online timestamp key.

## Writing a control

* `check.cel` returns `true` when the control passes. It reads fact areas by name (`identity.password.requiredLength`), the current asset as `item` for per-asset controls, and thresholds as `params`.
* Keep thresholds in `parameters` so a profile can change them without editing the pack.
* `remediation.action` accepts only the action types built into the module (see the schema). A pack can't add code, fact areas or actions.
* Framework references in these examples are proposals; verify them before any customer-facing export.

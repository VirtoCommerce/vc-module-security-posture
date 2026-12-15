# Rules: local examples

Virto's public rule packs (the source of truth for the public feed) and design-time examples of how Security Posture gets its knowledge. The published feeds are built and signed in `VirtoCommerce/vc-security-advisories`; see [PUBLISHING.md](PUBLISHING.md). The design is described in the [Security Posture Solution Design](https://claude.ai/artifact/K3Uq6m89d8qNNmqc8fiGGe) page, section 2b.

| Folder | What it holds | Format |
|---|---|---|
| `packs/` | `vc-best-practices.yaml` (Virto's controls) and `vc-guard.yaml` (Security Guard rules), published in the public feed; `org-example.yaml` (an organization's own controls) | VC Rule Pack v1, YAML |
| `profiles/` | `vc-recommended-production.yaml`: which packs apply, overrides, SLA | VC Profile v1, YAML |
| `facts/` | Two made-up fact snapshots: default settings and hardened settings | JSON, facts schema 1.0 |
| `advisories/osv/` | A fictional advisory for a Virto NuGet package | [OSV](https://ossf.github.io/osv-schema/) 1.6 |
| `advisories/kev/` | Trimmed shape of the CISA KEV catalog, fictional entry | CISA KEV JSON |
| `sources/` | The sources of one installation | JSON |
| `schema/` | JSON Schema of a rule pack | JSON Schema 2020-12 |
| `expected/` | Reviewed outcome of each fact snapshot, used as a test | JSON |
| `tools/` | `RulePackRunner` evaluates the rules | .NET 10 |

## Run the rules

```powershell
dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-default-production.json
dotnet run --project rules/tools/RulePackRunner -- rules rules/facts/example-hardened-production.json
```

The runner verifies a feed in `feeds/virto-public/` when there is one (signatures, expiry, hashes; for example a downloaded copy of the public feed), applies the profile, evaluates every CEL expression with [Celly](https://github.com/bsidio/celly) (Apache-2.0), matches packages against the OSV advisories, and compares the result with `expected/`. It exits with 1 when the result differs. After a reviewed change to a pack or a snapshot, add `--update-expected`.

## Writing a control

* `check.cel` returns `true` when the control passes. It reads fact areas by name (`identity.password.requiredLength`), the current asset as `item` for per-asset controls, and thresholds as `params`.
* Keep thresholds in `parameters` so a profile can change them without editing the pack.
* `remediation.action` accepts only the action types built into the module (see the schema). A pack can't add code, fact areas or actions.
* Framework references in these examples are proposals; verify them before any customer-facing export.

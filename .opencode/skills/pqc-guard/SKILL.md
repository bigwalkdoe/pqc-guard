---
name: pqc-guard
description: Find quantum-vulnerable cryptography (RSA, ECDSA, DH) and leaked secrets in Go, Python, Rust, Java and C++ code, then get a FIPS 203/204 migration recipe - via the pqc-guard CLI (scan, ci, verify, aggregate, scan-tls) or its MCP tools (scan_codebase, get_pqc_remediation_recipe). Use when auditing a codebase's crypto posture, gating a PR on new weak crypto, or planning a post-quantum migration.
---

# pqc-guard

Deterministic, AST-accurate scanner for quantum-vulnerable cryptography and secrets. Two ways in:

- **CLI** (any shell): `pqc-guard <scan|ci|verify|aggregate|scan-tls>`
- **MCP** (`stdio` server): `pqc-guard mcp` exposes two tools

## When to use it

- The user asks whether a codebase is post-quantum ready, or where RSA/ECC/DH is used.
- You need a CI gate that fails only on *new* weak crypto (baseline mode).
- You are planning a migration to ML-KEM / ML-DSA and want a language-specific recipe.
- You suspect leaked secrets (AWS keys, GitHub tokens, private keys, JWTs, hardcoded passwords).

Don't use it as a general linter - it only reports crypto and secret findings.

## Quick start

```bash
cargo install --path .        # or download a prebuilt Linux binary from Releases
pqc-guard scan .             # human-readable table
pqc-guard scan . --format json --output pqc-baseline.json
```

- No API key, no sign-up, no telemetry; local scan modes make no network calls (`scan-tls` connects only to the endpoint you name).

## The optimal loop

1. **Scan** - `pqc-guard scan . --format json` (or `scan_codebase` via MCP) for machine-readable findings with file, line range, snippet and NIST replacement primitive.
2. **Triage** - severity plus rule id per finding; secrets are reported alongside crypto.
3. **Get the recipe** - `get_pqc_remediation_recipe` with `language`, `primitive`, and `mode` (`hybrid` or `pure`) for FIPS 203/204 code examples.
4. **Fix** - apply the recipe at the exact call sites.
5. **Baseline and gate** - commit the reviewed baseline, then `pqc-guard ci . --baseline <file>` so only new findings fail the build.
6. **Verify** - `pqc-guard verify . --baseline <file>` after refactors.

## Rules of thumb

- Prefer JSON/SARIF output for parsing; the table is for humans.
- Generate the baseline from a reviewed state - a baseline created after adding weak crypto hides it.
- Suppressions are fingerprint-scoped and auditable: `{"version":1,"suppressions":[{"fingerprint":"<sha256>","rule_id":"...","reason":"..."}]}` via `--suppress`.
- Findings are AST-accurate: if a call site is reported, it is real code, not a comment or string.
- `scan-tls` is the only mode that talks to the network - only against endpoints the user owns or asked about.

## Command map

| Goal | CLI | MCP tool |
|---|---|---|
| Scan a codebase | `pqc-guard scan <path> [--format table\|json\|cyclonedx\|sarif] [--output f]` | `scan_codebase` (`path`, `severity`) |
| Migration recipe | - | `get_pqc_remediation_recipe` (`language`, `primitive`, `mode`) |
| CI gate on new findings | `pqc-guard ci . --baseline <file>` | - |
| Verify against baseline | `pqc-guard verify . --baseline <file>` | - |
| Multi-image SBOM aggregation | `pqc-guard aggregate ./images --format table` | - |
| Probe live TLS endpoint | `pqc-guard scan-tls example.com:443 --format json` | - |
| Suppress reviewed occurrences | `pqc-guard scan . --suppress .pqc-guard-suppress.json` | - |

## Troubleshooting

- **CI fails on old debt** - the baseline is missing or stale; regenerate it from a reviewed commit and commit it.
- **A suppression does not apply** - the fingerprint must match the exact finding; copy it from the JSON report and keep `rule_id` and `reason`.
- **No findings for a file you expect** - unsupported language, or the file is excluded by ignore rules; pqc-guard covers Go, Python, Rust, Java and C++.
- **SARIF not showing in code scanning** - upload the file produced by `--format sarif --output pqc-guard.sarif` through the CI integration (GitHub Action / GitLab component).
- **`scan-tls` fails** - the endpoint must be reachable from where you run it; local scans are unaffected.

## For other agents

- **Cursor / Claude Code / Windsurf**: stdio MCP entry `{"command": "pqc-guard", "args": ["mcp"]}`.
- **CI**: GitHub Action `bigwalkdoe/pqc-guard` with `path` and `baseline` inputs; GitLab via the published component.

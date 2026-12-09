# pqc-guard

`pqc-guard` is a deterministic scanner for quantum-vulnerable cryptography. It parses Go, Python, and Rust with tree-sitter, reports the algorithms that Shor's algorithm breaks, emits CycloneDX 1.6 CBOM and SARIF 2.1.0, and serves FIPS 203/204 migration recipes to AI agents over MCP.

## Install

```bash
cargo install --path .
```

The binary has no runtime services and no network calls. Scanning is local and repeatable.

## Install from a release

Prebuilt binaries are published on the [Releases page](https://github.com/bigwalkdoe/pqc-guard/releases) for Linux `x86_64` and `aarch64`. Each tarball ships with a `.sha256` checksum:

```bash
# Download (example: x86_64)
curl -LO https://github.com/bigwalkdoe/pqc-guard/releases/latest/download/pqc-guard-x86_64-unknown-linux-gnu.tar.gz
curl -LO https://github.com/bigwalkdoe/pqc-guard/releases/latest/download/pqc-guard-x86_64-unknown-linux-gnu.tar.gz.sha256

# Verify and extract
sha256sum -c pqc-guard-x86_64-unknown-linux-gnu.tar.gz.sha256
tar -xzf pqc-guard-x86_64-unknown-linux-gnu.tar.gz
install pqc-guard /usr/local/bin/

## Homebrew (template)

A starter formula lives in `Formula/pqc-guard.rb`. To publish via a tap, copy it into your tap repository and update the version + SHA256 per release.
```

## Scan

```bash
# Human-readable table (default)
pqc-guard scan .

# Machine-readable JSON
pqc-guard scan . --format json

# CycloneDX 1.6 CBOM
pqc-guard scan . --format cyclonedx --output cbom.json

# SARIF 2.1.0 for code scanning
pqc-guard scan . --format sarif --output pqc-guard.sarif
```

Options:

| Flag | Values | Default |
| --- | --- | --- |
| `--format` | `table`, `json`, `cyclonedx`, `sarif` | `table` |
| `--output` | file path | stdout |
| `--min-severity` | `all`, `critical` | `all` |
| `--fail-on` | `never`, `critical`, `any` | `never` |

Exit codes:

- `0` — scan completed and `--fail-on` was not triggered.
- `1` — the `--fail-on` threshold matched at least one finding.
- `2` — invalid path, I/O failure, or serialization error.

Use `--fail-on` in CI:

```bash
pqc-guard scan . --fail-on critical
```

The scan is deterministic: findings are sorted, IDs are stable UUIDv5 values, and CBOM serial numbers depend only on the discovered components. Set `SOURCE_DATE_EPOCH` to pin the CBOM metadata timestamp for reproducible builds.

## Additional scanning

Beyond source code, pqc-guard can inspect:

```bash
# X.509 certificates (PEM/DER) in the tree are scanned automatically.
# Dependency lockfiles (Cargo.lock, go.mod, requirements.txt) are scanned automatically.
# ELF/Mach-O/PE binaries are scanned automatically for linked crypto libraries.

# Probe a live TLS endpoint's certificate
pqc-guard scan-tls example.com:443
```

## Baselines and CI

Adopt the scanner incrementally by saving current findings as a baseline, then failing only on findings that are not in it:

```bash
# Save the current findings as a baseline
pqc-guard scan . --format json --output pqc-baseline.json

# After a migration, fail while any baseline finding remains
pqc-guard verify . --baseline pqc-baseline.json

# In CI, fail only when the scan finds something not in the baseline
pqc-guard ci . --baseline pqc-baseline.json
```

- `verify` exits `1` while any baseline fingerprint remains. New findings are printed as `NEW` but do not affect its exit code.
- `ci` exits `1` only when the scan has a fingerprint absent from the baseline.
- Both exit `2` for a missing or invalid baseline, or a scan error.

Baselines are ordinary `scan --format json` reports; only `findings[].fingerprint` is matched. Fingerprints ignore line numbers but include the scan-relative path, rule, and normalized snippet, so create and compare a baseline from the same root. Duplicate identical calls are counted as separate occurrences, so removing one copy does not resolve the other.

Create the baseline with the same root and scan options you compare against. A baseline made with `--min-severity critical` omits moderate findings, so `ci` reports them as new. Files the scanner skips are reported as warnings on stderr, but findings inside them are not visible to either gate. `verify` also warns when the baseline has findings but none of their fingerprints match the current scan, which usually means the two runs used different roots.

Both commands print a `Baseline` / `Resolved` / `Remaining` / `New` summary and list findings sorted by location.

## GitHub Action

The repository ships a composite action that builds the scanner from source. It expects a checked-out repository and installs its own Rust toolchain.

```yaml
name: pqc-guard

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: bigwalkdoe/pqc-guard@main
        with:
          path: .
          baseline: .github/pqc-baseline.json
```

| Input | Default | Values | Description |
| --- | --- | --- | --- |
| `path` | `.` | directory | Directory to scan, relative to the workspace. |
| `baseline` | `""` | JSON report path | Report from `pqc-guard scan --format json`. When set, only new fingerprints fail the job. |
| `fail-on` | `critical` | `never`, `critical`, `any` | Gate threshold when no baseline is set. |
| `min-severity` | `all` | `all`, `critical` | Minimum severity in the SARIF report and the no-baseline gate. |
| `sarif-file` | `pqc-guard.sarif` | file path | Output path for the SARIF file. Parent directories are created. |
| `upload-artifact` | `true` | `true`, `false` | Upload the SARIF file as a workflow artifact. |
| `upload-sarif` | `false` | `true`, `false` | Upload the SARIF file to GitHub code scanning. Requires `security-events: write`. |
| `artifact-name` | `pqc-guard-sarif` | artifact name | Name of the uploaded artifact. |
| `version` | `latest` | `latest` or `vX.Y.Z` | Release version to download. Falls back to building from source if unavailable. |

Output: `sarif-file` — path of the generated SARIF file.

Gate rules:

- With `baseline`, the job fails only when the scan contains a fingerprint absent from the baseline (`ci` semantics).
- Without `baseline`, `fail-on` controls the gate.
- `min-severity` filters the SARIF report and the no-baseline gate. In baseline mode the gate compares the full scan, because `ci` has no severity filter; a baseline created with `--min-severity critical` omits moderate findings, so those appear as new.
- The baseline must come from the same root as `path`; fingerprints include the scan-relative path.

Artifact upload is on by default and runs before the gate, so a failing scan still leaves the SARIF file for triage. To publish to GitHub code scanning, set `upload-sarif: true` and grant `security-events: write`; this needs GitHub Advanced Security on private repositories.

Create a baseline from the repository root:

```bash
pqc-guard scan . --format json --output .github/pqc-baseline.json
```

The action builds from source with `cargo build --release --locked`, so the repository must be checked out and the `Cargo.lock` must be committed. The dogfood workflow in this repository uses `uses: ./` from the same commit.

## MCP server

`pqc-guard mcp` serves two tools over MCP stdio. Point your agent at `examples/mcp.json`:

```json
{
  "mcpServers": {
    "pqc-guard": {
      "command": "pqc-guard",
      "args": ["mcp"]
    }
  }
}
```

Tools:

- `scan_codebase` — scans a directory and returns the JSON report. Parameters: `path` (string), `severity` (`all` or `critical`, optional).
- `get_pqc_remediation_recipe` — returns a language-specific migration recipe with code. Parameters: `language` (`go`, `python`, `rust`), `primitive` (`RSA`, `ECDSA`, `EdDSA`, `ECDH`, `DH`, `DSA`, `TLS`, including parameterized forms such as `RSA-2048`), and `mode` (`hybrid` for a transitional dual-stack rollout, `pure` for post-quantum only).

The recipes are embedded from `playbooks/fips_203_mlkem.md` and `playbooks/fips_204_mldsa.md`. RSA receives both a key-establishment and a signature recipe because the scanner cannot tell how a generated key will be used. TLS findings migrate key exchange to ML-KEM and note that certificate signatures follow FIPS 204. FIPS 205 (SLH-DSA) is mentioned as the hash-based alternative.

## Supported rules

| Rule | Primitive | Function | Risk | Recommended replacement |
| --- | --- | --- | --- | --- |
| `pqc-rsa-keygen` | RSA | key generation | critical | ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204) by use |
| `pqc-rsa-encrypt` | RSA | encryption | critical | ML-KEM-768 (FIPS 203) |
| `pqc-rsa-sign` | RSA | signature | critical | ML-DSA-65 (FIPS 204) |
| `pqc-ecdsa-keygen` | ECDSA | key generation | critical | ML-DSA-65 (FIPS 204) |
| `pqc-ecdsa-sign` | ECDSA | signature | critical | ML-DSA-65 (FIPS 204) |
| `pqc-eddsa-keygen` | EdDSA | key generation | critical | ML-DSA-65 (FIPS 204) |
| `pqc-ecdh-keygen` | ECDH | key generation | critical | ML-KEM-768 (FIPS 203) |
| `pqc-ecdh-exchange` | ECDH | key derivation | critical | ML-KEM-768 (FIPS 203) |
| `pqc-dsa-keygen` | DSA | key generation | critical | ML-DSA-65 (FIPS 204) |
| `pqc-dh-keygen` | DH | key generation | critical | ML-KEM-768 (FIPS 203) |
| `pqc-cert-classical` | TLS / cert | X.509 certificate | critical | ML-DSA-65 (FIPS 204) / ML-KEM-768 (FIPS 203) |
| `pqc-dep-classical` | Dependency | lockfile package | moderate | Review transitive dependency for PQC readiness |
| `pqc-binary-crypto` | Binary | linked library | moderate | Inspect linked crypto libraries |
| `pqc-tls-endpoint` | TLS | live endpoint cert | critical | ML-KEM (FIPS 203) / ML-DSA (FIPS 204) |

Critical findings are Shor-vulnerable asymmetric algorithms. Moderate findings cover SHA-1 and explicit classical-only TLS curves. Go 1.24 and newer default to the hybrid `X25519MLKEM768` group, so a bare `tls.Config` is not flagged; only an explicit classical `CurvePreferences` list is.

## Limitations

- No automatic baseline update or inline suppression comments; scope a baseline to the files being migrated.
- No AES key-size inference.
- No Ed25519 *usage* detection beyond key generation.
- Tree-sitter patterns are conservative: a finding means the pattern is present, not that the code is reachable or exploitable.
- Dependency scanning is name-based: it flags known classical-crypto packages in lockfiles, not transitive reachability.
- X.509 scanning inspects public-key algorithms only; no chain validation or trust evaluation.
- Container/binary scanning extracts linked-library markers; it does not deeply analyze compiled code.

Reports and recipes are migration guidance, not a certification of FIPS compliance. Validate APIs against the library versions you actually ship. The Rust `ml-dsa` crate, for example, has not been independently audited.

## Documentation

- `docs/architecture.md` — module map, scan flow, and contracts.
- `CONTRIBUTING.md` — build, test, and contribution conventions.
- `examples/` — scan, baseline, MCP, and action walkthroughs.
- `docs/superpowers/specs/` and `docs/superpowers/plans/` — design specs and implementation plans.
- `docs/branch-protection.md` — manual branch protection settings (requires GitHub Pro on private repos).

## Dashboard (optional)

An optional org-wide drift dashboard ships behind the `dashboard` feature:

```bash
cargo build --release --features dashboard
./target/release/pqc-guard-dashboard --bind 0.0.0.0:8080 --db ./pqc-guard.db
```

Ingest a scan report:

```bash
pqc-guard scan . --format json --output report.json
curl -X POST http://localhost:8080/api/reports \
  -H 'Content-Type: application/json' \
  -d "{\"repo\":\"my-repo\",\"commit\":\"$(git rev-parse HEAD)\",\"report\":$(cat report.json)}"
```

The UI at `/` lists repos with latest counts; `/api/repos/:repo/drift` compares the last two reports. Set `--token` (or `PQC_DASHBOARD_TOKEN`) to require `Authorization: Bearer <token>`.

Features: multi-tenant org scoping (`--org`), trend chart (`/api/repos/:repo/timeline`), webhook alerts on new findings (`--webhook-url`), rate limiting (60 req/min), audit log (`--audit-log`), token-from-file (`--token-file`), and a CLI ingest command (`pqc-guard dashboard ingest`).

Ingest from the CLI instead of hand-crafting curl:

```bash
pqc-guard dashboard ingest \
  --url http://localhost:8080 \
  --repo my-repo \
  --commit $(git rev-parse HEAD) \
  --branch main \
  .
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The design and implementation plan live in `docs/superpowers/specs/` and `docs/superpowers/plans/`.

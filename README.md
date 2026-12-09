# pqc-guard

`pqc-guard` is a deterministic scanner for quantum-vulnerable cryptography. It parses Go, Python, and Rust with tree-sitter, reports the algorithms that Shor's algorithm breaks, emits CycloneDX 1.6 CBOM and SARIF 2.1.0, and serves FIPS 203/204 migration recipes to AI agents over MCP.

## Install

```bash
cargo install --path .
```

The binary has no runtime services and no network calls. Scanning is local and repeatable.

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
| `pqc-tls-classical` | TLS | protocol configuration | moderate | X25519MLKEM768 (FIPS 203 hybrid) |
| `pqc-sha1` | SHA-1 | digest | moderate | SHA-384 or SHA-512 (FIPS 180-4) |

Critical findings are Shor-vulnerable asymmetric algorithms. Moderate findings cover SHA-1 and explicit classical-only TLS curves. Go 1.24 and newer default to the hybrid `X25519MLKEM768` group, so a bare `tls.Config` is not flagged; only an explicit classical `CurvePreferences` list is.

## Limitations

- No automatic baseline update or inline suppression comments; scope a baseline to the files being migrated.
- No X.509 parsing or certificate-chain inspection.
- No AES key-size inference.
- No Ed25519 *usage* detection beyond key generation.
- Tree-sitter patterns are conservative: a finding means the pattern is present, not that the code is reachable or exploitable.
- No network, package-manager, or dependency analysis. Rules report source-level API use.

Reports and recipes are migration guidance, not a certification of FIPS compliance. Validate APIs against the library versions you actually ship. The Rust `ml-dsa` crate, for example, has not been independently audited.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The design and implementation plan live in `docs/superpowers/specs/` and `docs/superpowers/plans/`.

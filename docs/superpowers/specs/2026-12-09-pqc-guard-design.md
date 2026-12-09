# pqc-guard — Weeks 1–2 design

Date: 2026-12-09
Status: draft for approval
Scope chosen by owner: **Weeks 1–2 core** — working scan CLI (CycloneDX + SARIF), rules for Go/Python/Rust, MCP server with two tools and embedded playbooks, tests. `verify`, `ci --baseline`, and the SaaS dashboard are explicitly out of this pass.

## 1. Intent

Give a developer or an AI coding agent a deterministic, offline inventory of quantum-vulnerable cryptography in a repository, plus the exact NIST FIPS 203/204 migration recipe for each hit. The loop we are building is:

1. `scan_codebase` (MCP) or `pqc-guard scan .` finds RSA/ECDSA/ECDH/DSA/DH (and Ed25519) at file/line precision.
2. `get_pqc_remediation_recipe` returns an approved migration pattern for the language and primitive.
3. The agent edits the code.
4. Re-running the scan proves the finding is gone.

The commercial wedge is CBOM compliance output today, and agent-assisted migration as the differentiator. Nothing in this pass phones home, calls an LLM, or edits user code.

## 2. Goals

- One static binary, `pqc-guard`, with `scan` and `mcp` subcommands.
- AST-based detection (tree-sitter), not regex: comments, strings, and dead imports must not produce findings.
- Multi-language in one run: Go (`.go`), Python (`.py`), Rust (`.rs`).
- Outputs: human table, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0.
- Deterministic findings: identical input produces identical findings and IDs.
- MCP stdio server exposing `scan_codebase` and `get_pqc_remediation_recipe`, with playbooks embedded in the binary.
- A test suite that proves detection, false-positive resistance, output shape, and recipe coverage.

## 3. Non-goals

- `pqc-guard verify` (post-edit baseline check) — next increment; the data model is designed to support it.
- `pqc-guard ci --baseline` / GitHub Action / SaaS dashboard / org-wide drift.
- Java, JavaScript/TypeScript, C#, C/C++, PHP rules.
- X.509 certificate parsing, TLS endpoint scanning, secret detection, SBOM ingestion.
- Automatic code modification by the scanner or server.
- Symmetric/hash coverage beyond SHA-1 and TLS config gaps; AES-128 key-size inference and SHA-256 flagging are deferred to avoid noise.
- Network access at runtime or build time beyond crates.io.

## 4. Anti-goals

- A finding that cannot point at an AST node.
- A scan that needs a network call, telemetry, or an API key.
- Output that changes between identical runs (random IDs, unordered findings).
- Recommendations that name a library version we have not checked against current docs.
- Claiming NIST compliance for an implementation; the tool reports and recommends, it does not certify.

## 5. Constraints and environment

- Rust 1.100 installed; edition 2024 is available.
- Registry versions confirmed 2026-12-09: `rmcp` 3.12.1, `tree-sitter` 0.27.2, `tree-sitter-python` 0.25.0, `tree-sitter-go` 0.25.0, `tree-sitter-rust` 0.24.2.
- `rmcp` 3.12 API differs from the blueprint: `#[tool_router]` / `#[tool_handler]`, `Parameters<T>`, `ServerConfig` from `get_info`, `ContentBlock`, and **schemars 1.x** (rmcp re-exports it). The blueprint's `#[tool(tool_box)]`, `#[tool(aggr)]`, `Content`, `ServerInfo`, and `schemars = "0.8"` would not compile.
- `Parser` is `Send` but not `Sync`; each rayon worker gets its own parser via `map_init`.
- `uuid` needs the `v5` feature for deterministic IDs (the blueprint lists only `v4`).
- Empty directory; no git repo yet. Will `git init` and commit this design before code.

## 6. Approaches considered

**A. Rule metadata in queries (`#set!`) vs. Rust capture table — chose Rust table.**
Query files stay pure detection with named captures (`pqc.rsa.keygen`). `src/scanner/rules.rs` maps capture → rule id, primitive, risk, NIST replacement, and per-language package recommendation. Trade-off: capture names must stay in sync across `.scm` and Rust, caught by a startup test that every capture in every query has a table entry. Chosen because the taxonomy stays typed, greppable, and unit-testable, and we avoid depending on the tree-sitter property-settings API.

**B. One CBOM component per finding vs. per algorithm — chose per algorithm.**
Components are deduplicated by algorithm + parameter set (`RSA-2048`, `ECDSA-P256`), with `evidence.occurrences` listing every file/line. Trade-off: a consumer loses per-hit component identity, which CBOM consumers do not need; the finding list remains in JSON and SARIF.

**C. Random UUID v4 finding IDs vs. deterministic — chose deterministic.**
`id = UUIDv5(file_path | capture | normalized_snippet | line_start)` plus a line-insensitive `fingerprint = UUIDv5(file_path | capture | normalized_snippet)`. Trade-off: IDs move when a line moves, but `fingerprint` is what a future baseline/verify matches on. Random IDs would make every run's output differ and make baseline diffing impossible.

**D. Playbooks as heading-structured Markdown vs. duplicated Rust data — chose Markdown.**
The two `.md` files are the single source. `src/playbook.rs` extracts `## <Language>` then `### ... (hybrid|pure)` sections. A test asserts every language × primitive-family × mode resolves to a non-empty section containing at least one fenced code block. Trade-off: formatting is a contract, so the parser rejects missing/misnamed headings at test time rather than silently returning prose.

**E. Single crate, `lib.rs` + `main.rs` — chosen.**
Blueprint has only `main.rs`; adding `src/lib.rs` lets integration tests and the MCP layer use the scanner without spawning the binary. Same binary output.

## 7. Architecture

```
src/main.rs            clap CLI: scan, mcp; exit-code policy
src/lib.rs             pub mod scanner, cbom, mcp, playbook
src/scanner/mod.rs     walker + rayon orchestration, ScanReport
src/scanner/engine.rs  parsers, compiled queries, match -> finding
src/scanner/rules.rs   CryptoFinding, risk taxonomy, capture table
src/cbom/mod.rs        format dispatch
src/cbom/cyclonedx.rs  CycloneDX 1.6 CBOM
src/cbom/sarif.rs      SARIF 2.1.0
src/mcp/mod.rs         stdio bootstrap
src/mcp/tools.rs       #[tool] handlers + testable *_impl functions
src/playbook.rs        heading lookup over embedded playbooks
rules/{go,python,rust}.scm
playbooks/{fips_203_mlkem.md,fips_204_mldsa.md}
tests/scan.rs          fixture integration + CLI smoke
tests/fixtures/...     vulnerable + decoy + clean files per language
```

Data flow: `ignore::WalkBuilder` yields candidate paths → rayon `map_init(Parser::new)` parses each file with the language's compiled `Query` → captures matching `pqc.*` become `CryptoFinding`s → dedupe/sort → `ScanReport` → table/JSON/CBOM/SARIF or MCP JSON.

Walker defaults (builder call): standard `ignore` filters (`.gitignore`, `.ignore`, `.git/info/exclude`, hidden entries), max file size 1 MiB, no symlink following, and built-in excludes for `node_modules/`, `vendor/`, `target/`, `.venv/`, `venv/`, `dist/`, `build/`, `__pycache__/`. Users can override with a committed ignore file; v1 has no extra flags.

## 8. Data model

```rust
pub struct CryptoFinding {
    pub id: String,                 // UUIDv5, stable per (file, capture, snippet, line)
    pub fingerprint: String,        // UUIDv5, line-insensitive; future verify key
    pub rule_id: String,            // language-neutral, e.g. "pqc-rsa-keygen"
    pub file_path: String,          // relative to scan root, forward slashes
    pub line_start: usize,          // 1-based
    pub line_end: usize,
    pub language: String,           // "go" | "python" | "rust"
    pub primitive: String,          // "RSA-2048", "ECDSA-P256", "ECDH", "Ed25519", ...
    pub bits: Option<u32>,
    pub curve: Option<String>,
    pub risk: QuantumRisk,          // Critical | Moderate
    pub code_snippet: String,       // full lines, capped at 10 lines / 800 chars
    pub nist_replacement: String,   // "ML-KEM-768 (FIPS 203)" etc.
    pub recommended_crate_or_pkg: String, // language-specific
}

pub struct ScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<CryptoFinding>,
    pub warnings: Vec<String>,
    pub counts: Counts,             // critical, moderate, by_language
}
```

Primitive string is display/filter data, not an enum: key size and curve are inferred from adjacent integer/identifier arguments where the query captures them (e.g. `rsa.GenerateKey(rand.Reader, 2048)` → `RSA-2048`), otherwise the family alone (`RSA`).

Parameter capture contract (builder call): a rule may add `@pqc_bits` on an integer literal or `@pqc_curve` on an identifier/selector. The engine reads the capture text, parses a decimal `u32` or normalizes the curve name (`P-256`, `P256`, `secp256r1` → `P-256`), and appends `-<bits>` / `-<curve>` to the primitive. If the capture is absent or unparseable, the family name stands; the finding is never dropped because of a parameter it could not read.

Risk: `Critical` = Shor-vulnerable asymmetric (RSA, ECDSA/EdDSA, ECDH, DSA, DH). `Moderate` = SHA-1 and config-level protocol gaps; Grover-weakened symmetric below target joins the same category when added later. SARIF maps Critical→`error`, Moderate→`warning`.

## 9. Detection rules (v1)

Every rule is a call/type/import node, never a bare identifier, so comments and strings cannot match.

**Go** (`crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/dsa`, `crypto/tls`, `crypto/aes`):
`rsa.GenerateKey`, `rsa.EncryptOAEP`, `rsa.EncryptPKCS1v15`, `rsa.SignPKCS1v15`, `ecdsa.GenerateKey`, `ecdsa.SignASN1`, `ecdh.*.GenerateKey`, `dsa.GenerateKey`, `tls.Config` whose `CurvePreferences` names classical curves only, with no `tls.X25519MLKEM768` (primitive `TLS`, Moderate — Go 1.24+ selects hybrid key exchange by default, so a bare config is not flagged; explicit classical preferences override that default), `sha1.New` / `sha1.Sum` (Moderate).

**Python** (`cryptography`, `ssl`):
`rsa.generate_private_key`, `ec.generate_private_key`, `dsa.generate_private_key`, `dh.generate_parameters`, an explicitly constructed `ssl.SSLContext` / `ssl.create_default_context` / `ssl.wrap_socket` call without a hybrid group (primitive `TLS`, Moderate; Python has no portable API to select hybrid groups yet, so this is a config-level gap, not a claim that the code chose classical groups), `hashlib.sha1`. Handles both `from ... import rsa; rsa.generate_private_key(...)` and full dotted imports. `.sign(` on arbitrary receivers is deliberately not flagged: without type information it would match unrelated objects.

**Rust** (`rsa`, `ring`, `openssl`, `p256`/`p384`, `ed25519-dalek`):
`RsaPrivateKey::new`, `RsaPublicKey::encrypt`, `ring::signature::RsaKeyPair::from_pkcs8`, `ring::agreement::EphemeralPrivateKey::generate`, `openssl::rsa::Rsa::generate`, `p256::SecretKey::random` / `p384`, `SigningKey::generate` (Ed25519).

**Additions beyond the blueprint:** Ed25519 (Shor-vulnerable signature) and SHA-1 are included because a PQC inventory that misses them is misleading; both are cheap given the same engine.

Capture naming: `pqc.<family>.<action>` (e.g. `pqc.rsa.keygen`, `pqc.ecdsa.sign`, `pqc.tls.classical`, `pqc.sha1`). A startup unit test compiles all three queries and asserts every `pqc.*` capture name exists in the Rust rule table, and every table entry is used by at least one query.

### Replacement mapping (v1)

| Detected | Replacement | Notes |
| --- | --- | --- |
| RSA / ECDH / DH key establishment | ML-KEM-768 (FIPS 203) | Hybrid `X25519MLKEM768` for TLS/interop; pure ML-KEM for internal services |
| RSA / ECDSA / DSA / Ed25519 signatures | ML-DSA-65 (FIPS 204) | SLH-DSA (FIPS 205) when hash-based signatures are required |
| RSA key generation (use unknown) | ML-KEM-768 or ML-DSA-65 by use | The scan cannot see how the key is used; the recipe tool returns both |
| SHA-1 | SHA-384 / SHA-512 | SHA-1 is already broken classically; SHA-256 stays adequate for most uses |

Package recommendations live in the Rust table, one per language, and are verified against current docs during implementation: Go `crypto/mlkem` / CIRCL, Python `cryptography`, Rust `ml-kem` / `ml-dsa` / `rustls` with `aws-lc-rs`. Playbooks list alternatives and the trade-offs; they do not invent APIs.

## 10. Playbooks

Two embedded files: `fips_203_mlkem.md` (KEM family) and `fips_204_mldsa.md` (signature family). Structure contract:

```
# <title>
<intro: what changes, what does not, migration order>

## Go
### RSA / ECDH → ML-KEM-768 (hybrid)
<prose + fenced code>
### RSA / ECDH → ML-KEM-768 (pure)
## Python
### ... (hybrid)
## Rust
### ... (hybrid)
```

`lookup_playbook(language, primitive, mode)` picks the family by primitive, then the language heading, then the subsection whose title ends in `(hybrid)` or `(pure)`. It returns the intro, the matched section, and a closing instruction to re-run `scan_codebase`. Unknown language/primitive/mode returns a tool-level error listing valid values, never a silent fallback.

Routing and mode semantics (builder call):
- KEM family (FIPS 203): `ECDH`, `DH`, `TLS`, and RSA used for key transport. `hybrid` = `X25519MLKEM768` / dual key exchange for interoperability; `pure` = ML-KEM-768 alone.
- Signature family (FIPS 204): `ECDSA`, `EdDSA`, `DSA`, and RSA used for signatures. `hybrid` = dual-sign (classical + ML-DSA-65) during a transition; `pure` = ML-DSA-65 alone.
- `TLS` resolves to the KEM playbook's language section plus a note that certificate signatures follow FIPS 204. `RSA` is the one ambiguous primitive: the tool returns the language sections from **both** playbooks with a note to choose by use, because a wrong guess would hand the agent the wrong migration. Findings already carry the specific `nist_replacement`, so the scan output disambiguates per site.

## 11. CLI contract

```
pqc-guard scan [PATH] \
  --format table|json|cyclonedx|sarif   (default: table) \
  --output <FILE>                       (default: stdout) \
  --min-severity all|critical           (default: all) \
  --fail-on never|critical|any          (default: never)

pqc-guard mcp
```

- `PATH` defaults to `.`; must be an existing directory.
- Findings are sorted by `(file_path, line_start, rule_id)`; JSON is pretty-printed with a trailing newline.
- Exit codes: `0` success, `1` gate hit (`--fail-on`), `2` usage/IO/parse error.
- `scan` writes only the report to stdout; diagnostics go to stderr. `mcp` writes **only** protocol frames to stdout; all logs go to stderr.
- No color when stdout is not a TTY.

## 12. Output contracts

**JSON**: `ScanReport` as above.

**CycloneDX 1.6 CBOM**: `bomFormat`, `specVersion: "1.6"`, `version: 1`, `metadata.timestamp` (respects `SOURCE_DATE_EPOCH`, else now), `metadata.tools.components[]` for pqc-guard, `metadata.component` for the scanned root, `components[]` with `type: "cryptographic-asset"`, `bom-ref: crypto/<algorithm|protocol>/<slug>`, `name`, `cryptoProperties`, and `evidence.occurrences[]` per file/line (`location` required, `line` and `additionalContext` optional, per the 1.6 schema). Algorithm findings use `assetType: "algorithm"` with `algorithmProperties.{primitive, parameterSetIdentifier, curve, cryptoFunctions, nistQuantumSecurityLevel}` (Critical→0, Moderate→1); TLS config findings use `assetType: "protocol"` with `protocolProperties.type: "tls"`. `serialNumber` is UUIDv5 over the sorted bom-refs so identical scans produce identical BOMs modulo timestamp.

CycloneDX primitive mapping: RSA→`pke`/`signature`, ECDH/DH→`key-agree`, ML-KEM→`kem`, ECDSA/EdDSA→`signature`, SHA→`hash`. Functions come from the captures (keygen, encrypt, sign, verify, keyderive, …). TLS findings do not get `algorithmProperties`; their `protocolProperties` has `type: "tls"` only, because v1 does not parse a protocol version.

**SARIF 2.1.0**: one run; `tool.driver` name/version/informationUri; `rules[]` for every rule in the taxonomy with `shortDescription`, `fullDescription`, `helpUri` (NIST FIPS page), tags, and `defaultConfiguration.level`; `results[]` with `ruleId`, `level`, message naming the primitive and replacement, `locations[].physicalLocation` (artifact URI relative to the root, region from line/column), and `partialFingerprints["pqcGuard/v1"] = fingerprint`.

## 13. MCP server

Bootstrap: `PqcServer.serve(stdio()).await` then `waiting()`, per rmcp 3.12. Handlers are thin wrappers over `scan_codebase_impl` / `get_recipe_impl` so they can be tested without a transport. `scan_codebase` runs `scan_directory` in `spawn_blocking`.

- `scan_codebase { path, severity? }` → JSON `ScanReport`; `severity` is `all` (default) or `critical`. Counts and findings reflect the filter; `files_scanned` still describes the whole walk. Missing path/invalid dir → tool-level error (`CallToolResult::error`), not a protocol error.
- `get_pqc_remediation_recipe { language, primitive, mode }` → playbook section text.
- Server instructions tell the agent: scan first, fetch the recipe before editing, re-scan to verify.

## 14. Testing and verification

- `cargo build`, `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Unit: rule-table/query sync; fingerprint determinism; playbook matrix (3 languages × 2 families × 2 modes) non-empty and fenced; CBOM component dedupe; SARIF levels/fingerprints.
- Fixtures: per language, one vulnerable file with expected exact findings (file/line/rule), one decoy file (vulnerable names in comments and strings, no findings), one clean file (no findings). No fixture may produce a warning.
- CLI smoke: run the built binary against fixtures for each format; parse JSON/CBOM/SARIF; assert exit codes for `--fail-on critical` and a clean directory.
- MCP: call the `*_impl` functions directly; assert unknown inputs error and valid inputs return the playbook section.
- CBOM shape checked against CycloneDX 1.6 schema fields (no network in tests; fields verified against the published schema during implementation).
- Performance smoke: scanning the fixtures completes well under a second; no assertion on large repos in this pass.

## 15. Risks

- **rmcp 3.12 is new and churns.** Pin `=3.12.1`, compile the server first, and keep handlers thin. If the macro API differs from the README examples, adjust before building the rest.
- **Grammar/runtime ABI.** tree-sitter 0.27 with python/go 0.25 and rust 0.24.2 is expected to work via `LANGUAGE.into()`; first task is a compile spike. If a grammar needs a different runtime, pin the compatible pair rather than mixing.
- **Playbook drift.** Library recommendations age fast. Keep them in one table, verify each against docs.rs/PyPI during implementation, and phrase versions as "current stable at time of writing" with a link.
- **CBOM validity.** A hand-rolled JSON writer can omit required fields. Build against the published 1.6 schema and unit-test the exact object shape.
- **Scope creep.** `verify`, `ci`, and SaaS are out; the fingerprint field is the only concession, and it costs one field.

## 16. Done when

- `pqc-guard scan tests/fixtures --format json` reports the expected findings and zero false positives from decoys.
- `--format cyclonedx` and `--format sarif` produce schema-shaped output for the fixtures.
- `pqc-guard mcp` starts and its two tools return the scan JSON and the correct recipe (verified by direct handler tests; optional Inspector smoke if available).
- `cargo test`, `clippy -D warnings`, and `fmt --check` pass.
- README documents install, scan, MCP config, exit codes, and limitations; `examples/mcp.json` matches the blueprint's snippet.

## 17. Left to the builder

- Exact query patterns per grammar node (iterate against fixtures), including the `@pqc_bits` / `@pqc_curve` capture placement; the capture contract is fixed in §8.
- Table/output module split and internal helper names.
- Whether to add `--jobs`, `--max-file-size`, or `--exclude` flags (defaults are fine for v1).
- README wording and the exact library versions cited in playbooks (verified at build time).

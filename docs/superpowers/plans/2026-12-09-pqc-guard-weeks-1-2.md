# pqc-guard Weeks 1–2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the `pqc-guard` CLI and MCP server that AST-scans Go/Python/Rust repos for quantum-vulnerable cryptography, emits CycloneDX 1.6 CBOM and SARIF 2.1.0, and serves FIPS 203/204 migration recipes to coding agents.

**Architecture:** One crate with a `lib.rs` for testable scanning/reporting and a thin `main.rs` for clap. `ignore` walks the tree, rayon runs one tree-sitter parser per worker, captures named `pqc.*` map through a static Rust rule table to findings, and serializers turn a `ScanReport` into table/JSON/CBOM/SARIF. `rmcp` serves two tools over stdio with the playbooks embedded via `include_str!`.

**Tech Stack:** Rust 2024, `clap` 4.5, `tokio` 1.43, `rmcp` =3.12.1, `schemars` 1, `tree-sitter` 0.27.2 with python/go 0.25 and rust 0.24, `ignore`, `rayon`, `serde`, `serde_json`, `uuid` v5, `chrono`.

**Spec:** `docs/superpowers/specs/2026-12-09-pqc-guard-design.md`

## Global Constraints

- `edition = "2024"`, `rust-version = "1.85"`; do not add dependencies outside the spec without asking.
- Pin `rmcp = "=3.12.1"`; use its 3.12 API (`#[tool_router]`, `#[tool_handler]`, `Parameters<T>`, `ServerConfig`, `ContentBlock`, schemars 1.x).
- No network access at runtime; tests must pass offline after `cargo fetch`.
- Findings are sorted by `(file_path, line_start, rule_id)`; identical input produces identical JSON/CBOM/SARIF except `metadata.timestamp`.
- Report bytes go to stdout; diagnostics go to stderr. In `mcp` mode stdout carries protocol frames only.
- Paths in reports are relative to the scan root with `/` separators.
- No `unsafe`. `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` must pass.
- Every commit message uses conventional prefixes (`feat:`, `test:`, `docs:`, `fix:`).

## Review Focus

- A `.go`/`.py`/`.rs` file over 1 MiB or with invalid UTF-8 must be skipped with a warning, never read into memory or panic. (Test in Task 8.)
- A permission-denied directory or file must become a warning and the scan must continue. (Test in Task 8.)
- An empty repo, or one with no supported files, must produce a valid empty report and exit 0. (Tests in Tasks 8 and 11.)
- Syntactically broken source must not panic; findings come only from nodes tree-sitter actually parsed. (Test in Task 3.)
- CRLF and multi-byte Unicode must not shift line numbers or corrupt snippets. (Test in Task 3.)

## File Map

```
Cargo.toml                 deps + edition
src/main.rs                clap CLI, table renderer, exit codes
src/lib.rs                 module exports
src/scanner/mod.rs         walker, rayon, ScanReport, filtering
src/scanner/engine.rs      languages, compiled queries, capture -> finding
src/scanner/rules.rs       QuantumRisk, CryptoFinding, RuleSpec, RULES
src/cbom/mod.rs            re-exports
src/cbom/cyclonedx.rs      CBOM 1.6 serializer
src/cbom/sarif.rs          SARIF 2.1.0 serializer
src/playbook.rs            embedded markdown lookup
src/mcp/mod.rs             stdio bootstrap
src/mcp/tools.rs           tools, request structs, testable impls
rules/{go,python,rust}.scm
playbooks/{fips_203_mlkem.md,fips_204_mldsa.md}
tests/{abi_smoke,rmcp_smoke,rules,engine,go_rules,python_rules,rust_rules,moderate_rules,walker,cbom,sarif,cli,playbook,mcp_tools}.rs
tests/fixtures/{go,python,rust}/...
README.md
examples/mcp.json
```

---

### Task 1: Scaffold, pinned dependencies, ABI and rmcp compile smoke

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `src/lib.rs`, `src/main.rs`, `src/scanner/mod.rs`, `src/mcp/mod.rs`
- Test: `tests/abi_smoke.rs`, `tests/rmcp_smoke.rs`

**Interfaces:**
- Consumes: nothing.
- Produces: a crate that builds and proves `tree-sitter` 0.27 loads all three 0.25/0.24 grammars, and `rmcp` 3.12 macros compile.

- [ ] **Step 1: Write the failing ABI test**

```rust
// tests/abi_smoke.rs
use tree_sitter::Parser;

fn parse(language: tree_sitter::Language, source: &str) -> tree_sitter::Tree {
    let mut parser = Parser::new();
    parser.set_language(&language).expect("grammar ABI");
    parser.parse(source, None).expect("parse")
}

#[test]
fn pinned_grammars_parse_go_python_rust() {
    let go = parse(tree_sitter_go::LANGUAGE.into(), "package main\nfunc f() { rsa.GenerateKey(nil, 2048) }\n");
    assert!(!go.root_node().has_error());

    let py = parse(tree_sitter_python::LANGUAGE.into(), "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(key_size=2048)\n");
    assert!(!py.root_node().has_error());

    let rs = parse(tree_sitter_rust::LANGUAGE.into(), "fn f() { let _ = rsa::RsaPrivateKey::new(&mut rng, 2048); }\n");
    assert!(!rs.root_node().has_error());
}
```

- [ ] **Step 2: Write the rmcp compile smoke test**

```rust
// tests/rmcp_smoke.rs
use rmcp::{handler::server::wrapper::Parameters, schemars::JsonSchema, tool, tool_handler, tool_router, ServerHandler};

#[derive(Debug, serde::Deserialize, JsonSchema)]
struct EchoParams {
    value: String,
}

#[derive(Clone)]
struct SmokeServer;

#[tool_router]
impl SmokeServer {
    #[tool(description = "echo")]
    fn echo(&self, Parameters(p): Parameters<EchoParams>) -> String {
        p.value
    }
}

#[tool_handler(name = "smoke", version = "0.0.0")]
impl ServerHandler for SmokeServer {}

#[test]
fn rmcp_312_macros_compile() {
    let _ = SmokeServer;
}
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `cargo test --test abi_smoke --test rmcp_smoke`
Expected: FAIL — no `Cargo.toml` / manifest not found.

- [ ] **Step 4: Write the manifest and skeleton**

`Cargo.toml`:

```toml
[package]
name = "pqc-guard"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
description = "Deterministic Post-Quantum Cryptography scanner and MCP remediation server"

[dependencies]
clap = { version = "4.5", features = ["derive"] }
tokio = { version = "1.43", features = ["full"] }
anyhow = "1.0"
thiserror = "2.0"
rmcp = { version = "=3.12.1", features = ["server", "macros", "transport-io", "schemars"] }
schemars = "1"
ignore = "0.4"
rayon = "1.10"
tree-sitter = "0.27.2"
tree-sitter-python = "0.25"
tree-sitter-go = "0.25"
tree-sitter-rust = "0.24"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
uuid = { version = "1.11", features = ["v5"] }
chrono = { version = "0.4", features = ["serde"] }

[profile.release]
lto = true
```

`.gitignore`: `/target`, `*.cbom.json`, `*.sarif`.

`src/lib.rs`:

```rust
pub mod mcp;
pub mod scanner;
```

`src/scanner/mod.rs`: `pub mod rules;` only for now.
`src/mcp/mod.rs`: empty.
`src/main.rs`:

```rust
fn main() {
    println!("pqc-guard {}", env!("CARGO_PKG_VERSION"));
}
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test --test abi_smoke --test rmcp_smoke`
Expected: PASS, 2 tests. If `set_language` or a macro fails, stop and pin the compatible versions before continuing.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock .gitignore src tests/abi_smoke.rs tests/rmcp_smoke.rs
git commit -m "chore: scaffold crate and pin grammar/rmcp ABI"
```

---

### Task 2: Rules model and taxonomy table

**Files:**
- Modify: `src/scanner/mod.rs`
- Create: `src/scanner/rules.rs`
- Test: `tests/rules.rs`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `pub enum QuantumRisk { Critical, Moderate }` with `as_str() -> &'static str` (`"critical"`/`"moderate"`), `Serialize`/`Deserialize` lowercase.
  - `pub struct Packages { pub go: &'static str, pub python: &'static str, pub rust: &'static str }` with `for_language(&self, language: &str) -> Option<&'static str>`.
  - `pub struct RuleSpec { pub rule_id, pub capture, pub primitive, pub risk, pub crypto_function, pub nist_replacement, pub help_uri, pub packages }` (all `&'static str` except `risk`).
  - `pub static RULES: &[RuleSpec]` with exactly 12 entries (table below).
  - `pub fn lookup_rule(capture: &str) -> Option<&'static RuleSpec>`.
  - `pub struct CryptoFinding { id, fingerprint, rule_id, file_path, line_start, line_end, language, primitive, bits: Option<u32>, curve: Option<String>, risk, code_snippet, nist_replacement, recommended_crate_or_pkg }`.
  - `pub struct Counts { total, critical, moderate, by_language: BTreeMap<String, usize> }` with `Default`.
  - Derives on `CryptoFinding`/`Counts`: `Debug, Clone, PartialEq, Serialize, Deserialize`; `QuantumRisk` also `Eq`.

Rule table (rule_id / capture / primitive / risk / crypto_function / replacement / help_uri):

| rule_id | capture | primitive | risk | function | replacement | help |
|---|---|---|---|---|---|---|
| pqc-rsa-keygen | pqc.rsa.keygen | RSA | Critical | keygen | ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204) by use | fips/203 |
| pqc-rsa-encrypt | pqc.rsa.encrypt | RSA | Critical | encrypt | ML-KEM-768 (FIPS 203) | fips/203 |
| pqc-rsa-sign | pqc.rsa.sign | RSA | Critical | sign | ML-DSA-65 (FIPS 204) | fips/204 |
| pqc-ecdsa-keygen | pqc.ecdsa.keygen | ECDSA | Critical | keygen | ML-DSA-65 (FIPS 204) | fips/204 |
| pqc-ecdsa-sign | pqc.ecdsa.sign | ECDSA | Critical | sign | ML-DSA-65 (FIPS 204) | fips/204 |
| pqc-eddsa-keygen | pqc.eddsa.keygen | EdDSA | Critical | keygen | ML-DSA-65 (FIPS 204) | fips/204 |
| pqc-ecdh-keygen | pqc.ecdh.keygen | ECDH | Critical | keygen | ML-KEM-768 (FIPS 203) | fips/203 |
| pqc-ecdh-exchange | pqc.ecdh.exchange | ECDH | Critical | keyderive | ML-KEM-768 (FIPS 203) | fips/203 |
| pqc-dsa-keygen | pqc.dsa.keygen | DSA | Critical | keygen | ML-DSA-65 (FIPS 204) | fips/204 |
| pqc-dh-keygen | pqc.dh.keygen | DH | Critical | keygen | ML-KEM-768 (FIPS 203) | fips/203 |
| pqc-tls-classical | pqc.tls.classical | TLS | Moderate | other | X25519MLKEM768 (FIPS 203 hybrid) | fips/203 |
| pqc-sha1 | pqc.sha1 | SHA-1 | Moderate | hash | SHA-384 or SHA-512 (FIPS 180-4) | fips/180-4 |

Help URIs: `https://csrc.nist.gov/pubs/fips/203/final`, `.../204/final`, `.../180-4/upd1/final`.

Package recommendations (same for both rows that share a primitive family):
- ML-KEM: Go `crypto/mlkem` (Go 1.24+) or `github.com/cloudflare/circl/kem`; Python `cryptography` (OpenSSL backend); Rust `ml-kem` + `rustls` with `aws-lc-rs`.
- ML-DSA: Go `github.com/cloudflare/circl/sign/mldsa/mldsa65`; Python `cryptography`; Rust `ml-dsa`.
- RSA keygen (mixed use): combine the ML-KEM and ML-DSA strings, e.g. Go `crypto/mlkem (Go 1.24+) or github.com/cloudflare/circl/kem; ML-DSA via github.com/cloudflare/circl/sign/mldsa/mldsa65`.
- TLS: Go `crypto/tls` (`tls.X25519MLKEM768`); Python `ssl` + OpenSSL 3.5; Rust `rustls` with `aws-lc-rs`.
- SHA-1: Go `crypto/sha512`; Python `hashlib.sha384`/`sha512`; Rust `sha2`.

- [ ] **Step 1: Write the failing taxonomy tests**

```rust
// tests/rules.rs
use pqc_guard::scanner::rules::{lookup_rule, QuantumRisk, RULES};

#[test]
fn every_rule_id_is_unique_and_fields_are_filled() {
    let mut ids: Vec<_> = RULES.iter().map(|r| r.rule_id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), RULES.len());
    assert_eq!(RULES.len(), 12);
    for rule in RULES {
        assert!(!rule.capture.is_empty());
        assert!(rule.capture.starts_with("pqc."));
        assert!(!rule.nist_replacement.is_empty());
        assert!(rule.help_uri.starts_with("https://csrc.nist.gov/"));
        assert!(!rule.packages.go.is_empty());
    }
}

#[test]
fn lookup_returns_risk_and_language_package() {
    let rule = lookup_rule("pqc.rsa.keygen").expect("rule");
    assert_eq!(rule.risk, QuantumRisk::Critical);
    let enc = lookup_rule("pqc.rsa.encrypt").expect("rule");
    assert_eq!(enc.packages.for_language("go"), Some("crypto/mlkem (Go 1.24+) or github.com/cloudflare/circl/kem"));
    assert_eq!(lookup_rule("pqc.unknown"), None);
    assert_eq!(QuantumRisk::Moderate.as_str(), "moderate");
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test rules`
Expected: FAIL — module `scanner::rules` missing.

- [ ] **Step 3: Implement `src/scanner/rules.rs`**

Add `pub mod rules;` to `src/scanner/mod.rs`. Define the structs with `#[derive(Debug, Clone, Serialize, Deserialize)]`, `#[serde(rename_all = "lowercase")]` on `QuantumRisk`, a `Packages::for_language` match on `"go" | "python" | "rust"`, the 12 `RuleSpec` constants, `pub static RULES: &[RuleSpec] = &[...]`, and a linear `lookup_rule`.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test rules`
Expected: PASS, 2 tests.

- [ ] **Step 5: Commit**

```bash
git add src/scanner tests/rules.rs
git commit -m "feat: add vulnerability taxonomy and rule table"
```

---

### Task 3: Engine — parse, query, capture, deterministic finding

**Files:**
- Modify: `src/scanner/mod.rs`
- Create: `src/scanner/engine.rs`, `rules/go.scm`, `rules/python.scm`, `rules/rust.scm`
- Test: `tests/engine.rs`

**Interfaces:**
- Consumes: `rules::{lookup_rule, CryptoFinding, QuantumRisk}`.
- Produces:
  - `pub enum Language { Go, Python, Rust }` (`Copy`, `PartialEq`, `Eq`, `Hash`) with `from_path(&Path) -> Option<Language>` (`.go`, `.py`, `.rs`), `as_str()`.
  - `#[derive(Debug, thiserror::Error)] #[error("{0}")] pub struct EngineError(pub String)`.
  - `pub fn scan_source(language: Language, rel_path: &str, source: &str) -> Result<Vec<CryptoFinding>, EngineError>`
  - `pub fn scan_with_parser(parser: &mut Parser, language: Language, rel_path: &str, source: &str) -> Result<Vec<CryptoFinding>, EngineError>`
  - `pub fn all_captures() -> Vec<(Language, String)>` for the query/rules sync test.

Behavior: compile each `.scm` once (`LazyLock`); parse; iterate matches with `tree_sitter::StreamingIterator`; for each match take the capture whose name starts `pqc.`; look up the rule; node range → 1-based lines; snippet = at most 10 full lines, 800 chars, `\n` joined; optional `pqc_bits` (parse decimal `u32`) and `pqc_curve` (normalize `P256`/`p256`/`SECP256R1`/`prime256v1`/`ECDH_P256` → `P-256`, same for 384/521; strip `ec.`/`elliptic.` prefixes first) append `-<value>` to the rule primitive; `recommended_crate_or_pkg` from `rule.packages.for_language(language)`; dedupe by `(start_byte, end_byte, rule_id)` preferring a finding that has `bits`/`curve`; sort by `(line_start, rule_id)`.

IDs: `fingerprint = UUIDv5(NAMESPACE_URL, "{rel_path}\x1f{capture}\x1f{normalized_snippet}")`, `id = UUIDv5(NAMESPACE_URL, "{fingerprint}\x1f{line_start}")`; `normalized_snippet` is the snippet with runs of whitespace collapsed to one space.

- [ ] **Step 1: Write the failing engine tests**

```rust
// tests/engine.rs
use pqc_guard::scanner::engine::{scan_source, Language};

const GO_RSA: &str = "package main\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n";

#[test]
fn detects_rsa_keygen_with_bits_and_line() {
    let f = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "pqc-rsa-keygen");
    assert_eq!(f[0].primitive, "RSA-2048");
    assert_eq!(f[0].line_start, 2);
    assert!(f[0].code_snippet.contains("GenerateKey"));
    assert!(f[0].recommended_crate_or_pkg.contains("crypto/mlkem"));
    assert!(!f[0].id.is_empty());
    assert!(!f[0].fingerprint.is_empty());
}

#[test]
fn ignores_calls_inside_comments() {
    let src = "package main\n// rsa.GenerateKey(rand.Reader, 2048)\nfunc f() {}\n";
    assert!(scan_source(Language::Go, "a.go", src).unwrap().is_empty());
}

#[test]
fn is_deterministic_and_fingerprint_ignores_line_shift() {
    let a = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    let b = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    assert_eq!(a[0].id, b[0].id);
    let moved = format!("// moved\n{GO_RSA}");
    let c = scan_source(Language::Go, "a.go", &moved).unwrap();
    assert_eq!(a[0].fingerprint, c[0].fingerprint);
    assert_ne!(a[0].id, c[0].id);
}

#[test]
fn handles_crlf_and_unicode_without_shifting_lines() {
    let src = "package main\r\n// héllo 🚀\r\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\r\n";
    let f = scan_source(Language::Go, "a.go", src).unwrap();
    assert_eq!(f[0].line_start, 3);
    assert!(!f[0].code_snippet.contains('\r'));
}

#[test]
fn syntax_errors_do_not_panic() {
    let src = "package main\nfunc f( {\n rsa.GenerateKey(rand.Reader, 2048)\n}\n";
    assert!(scan_source(Language::Go, "a.go", src).is_ok());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test engine`
Expected: FAIL — `engine` module missing.

- [ ] **Step 3: Implement the engine and the initial Go query**

Create comment-only `rules/python.scm` and `rules/rust.scm` (a `; placeholder` line compiles as a valid empty query). In `rules/go.scm` start with:

```scheme
; RSA key generation
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @func)
  arguments: (argument_list
    (selector_expression) @_rand
    (integer) @pqc_bits)
  (#eq? @pkg "rsa")
  (#eq? @func "GenerateKey")) @pqc.rsa.keygen
```

Use `include_str!("../../rules/go.scm")` in `engine.rs`. The query compiler runs in `LazyLock<QuerySet>`; a compile failure panics with the query error, and the Task 3 sync test below makes that impossible to ship.

Add to `tests/engine.rs`:

```rust
#[test]
fn every_query_capture_has_a_rule() {
    for (_lang, capture) in pqc_guard::scanner::engine::all_captures() {
        if capture.starts_with("pqc.") {
            assert!(pqc_guard::scanner::rules::lookup_rule(&capture).is_some(), "{capture}");
        }
    }
}
```

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test engine`
Expected: PASS, 6 tests.

- [ ] **Step 5: Commit**

```bash
git add rules src/scanner tests/engine.rs
git commit -m "feat: add tree-sitter engine with deterministic findings"
```

---

### Task 4: Go asymmetric rules and fixtures

**Files:**
- Modify: `rules/go.scm`
- Create: `tests/fixtures/go/vulnerable.go`, `tests/fixtures/go/decoys.go`, `tests/fixtures/go/clean.go`
- Test: `tests/go_rules.rs`

**Interfaces:**
- Consumes: `scan_source(Language::Go, ...)`.
- Produces: captures `pqc.rsa.keygen`, `pqc.rsa.encrypt`, `pqc.rsa.sign`, `pqc.ecdsa.keygen`, `pqc.ecdsa.sign`, `pqc.ecdh.keygen`, `pqc.dsa.keygen`.

- [ ] **Step 1: Write the fixtures and the failing test**

`vulnerable.go` contains exactly one call per line in this order (add imports so it is valid Go):

```go
package vuln

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func f() {
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.EncryptOAEP(nil, rand.Reader, &rsa.PublicKey{}, nil, nil)
	rsa.SignPKCS1v15(rand.Reader, &rsa.PrivateKey{}, 0, nil)
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsa.SignASN1(rand.Reader, &ecdsa.PrivateKey{}, nil)
	ecdh.P256().GenerateKey(rand.Reader)
	dsa.GenerateKey(&dsa.PrivateKey{}, dsa.L2048N256)
}
```

`decoys.go` repeats every call in `//` comments, in a raw string, and in a quoted string. `clean.go` uses `crypto/sha256` and `crypto/aes` only (no asymmetric calls).

```rust
// tests/go_rules.rs
use std::fs;
use pqc_guard::scanner::engine::{scan_source, Language};

fn scan(name: &str) -> Vec<pqc_guard::scanner::rules::CryptoFinding> {
    let src = fs::read_to_string(format!("tests/fixtures/go/{name}")).unwrap();
    scan_source(Language::Go, name, &src).unwrap()
}

#[test]
fn finds_each_go_asymmetric_primitive_once() {
    let f = scan("vulnerable.go");
    let got: Vec<_> = f.iter().map(|x| (x.rule_id.as_str(), x.primitive.as_str())).collect();
    assert_eq!(got, vec![
        ("pqc-rsa-keygen", "RSA-2048"),
        ("pqc-rsa-encrypt", "RSA"),
        ("pqc-rsa-sign", "RSA"),
        ("pqc-ecdsa-keygen", "ECDSA-P-256"),
        ("pqc-ecdsa-sign", "ECDSA"),
        ("pqc-ecdh-keygen", "ECDH-P-256"),
        ("pqc-dsa-keygen", "DSA"),
    ]);
    assert!(f.iter().all(|x| x.line_start >= 14));
}

#[test]
fn decoys_and_clean_files_produce_nothing() {
    assert!(scan("decoys.go").is_empty());
    assert!(scan("clean.go").is_empty());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test go_rules`
Expected: FAIL — the extended patterns are missing, so most findings are absent.

- [ ] **Step 3: Add the Go query patterns**

Extend `rules/go.scm` with one pattern per rule. Capture the `call_expression` as the rule name. For encrypt/sign, use `#any-of?` over the function names. Capture `@pqc_curve` from `elliptic.P256()` / `ecdh.P256()` selectors; the engine normalizes them to `P-256`. For `ecdh.P256().GenerateKey`, the function is a selector whose operand is a call expression.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test go_rules --test engine`
Expected: PASS. Adjust fixture line assertions to the real file, keeping the expected rule order.

- [ ] **Step 5: Commit**

```bash
git add rules/go.scm tests/fixtures/go tests/go_rules.rs
git commit -m "feat: detect Go asymmetric crypto"
```

---

### Task 5: Python asymmetric rules and fixtures

**Files:**
- Modify: `rules/python.scm`
- Create: `tests/fixtures/python/vulnerable.py`, `tests/fixtures/python/decoys.py`, `tests/fixtures/python/clean.py`
- Test: `tests/python_rules.rs`

**Interfaces:**
- Consumes: `scan_source(Language::Python, ...)`.
- Produces: `pqc.rsa.keygen`, `pqc.ecdsa.keygen`, `pqc.dsa.keygen`, `pqc.dh.keygen`.

- [ ] **Step 1: Write the fixtures and the failing test**

`vulnerable.py`:

```python
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
dsa_key = dsa.generate_private_key(key_size=2048)
dh_params = dh.generate_parameters(generator=2, key_size=2048)
```

`decoys.py` puts each call in `#` comments and in triple-quoted strings. `clean.py` uses `hashlib.sha256`.

```rust
// tests/python_rules.rs
use std::fs;
use pqc_guard::scanner::engine::{scan_source, Language};

#[test]
fn finds_python_asymmetric_key_generation() {
    let src = fs::read_to_string("tests/fixtures/python/vulnerable.py").unwrap();
    let f = scan_source(Language::Python, "vulnerable.py", &src).unwrap();
    let got: Vec<_> = f.iter().map(|x| (x.rule_id.as_str(), x.primitive.as_str())).collect();
    assert_eq!(got, vec![
        ("pqc-rsa-keygen", "RSA-2048"),
        ("pqc-ecdsa-keygen", "ECDSA-P-256"),
        ("pqc-dsa-keygen", "DSA-2048"),
        ("pqc-dh-keygen", "DH-2048"),
    ]);
}

#[test]
fn python_decoys_and_clean_files_produce_nothing() {
    for name in ["decoys.py", "clean.py"] {
        let src = fs::read_to_string(format!("tests/fixtures/python/{name}")).unwrap();
        assert!(scan_source(Language::Python, name, &src).unwrap().is_empty(), "{name}");
    }
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test python_rules`
Expected: FAIL — no findings.

- [ ] **Step 3: Add the Python query patterns**

Match calls by the full function text so both `rsa.generate_private_key` and `cryptography...rsa.generate_private_key` work:

```scheme
(call
  function: (attribute) @fn
  (#match? @fn "\\.generate_private_key$")
  (#match? @fn "(^|\\.)rsa\\.")) @pqc.rsa.keygen
```

Repeat for `ec.`, `dsa.`, `dh.`. Add a second pattern per keygen that captures `key_size` as `@pqc_bits` (keyword argument with `(#eq? @k "key_size")`) and one that captures the curve argument as `@pqc_curve` (`ec.SECP256R1` → engine normalizes). Duplicate matches are deduped by the engine, preferring the one with parameters.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test python_rules --test engine`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rules/python.scm tests/fixtures/python tests/python_rules.rs
git commit -m "feat: detect Python asymmetric crypto"
```

---

### Task 6: Rust asymmetric rules and fixtures

**Files:**
- Modify: `rules/rust.scm`
- Create: `tests/fixtures/rust/vulnerable.rs`, `tests/fixtures/rust/decoys.rs`, `tests/fixtures/rust/clean.rs`
- Test: `tests/rust_rules.rs`

**Interfaces:**
- Consumes: `scan_source(Language::Rust, ...)`.
- Produces: `pqc.rsa.keygen`, `pqc.rsa.encrypt`, `pqc.rsa.sign`, `pqc.ecdh.exchange`, `pqc.ecdsa.keygen`, `pqc.eddsa.keygen`.

- [ ] **Step 1: Write the fixtures and the failing test**

`vulnerable.rs` (each on its own line):

```rust
use rsa::{RsaPrivateKey, RsaPublicKey};
use p256::SecretKey;

fn f(rng: &mut impl rand::RngCore) {
    let _ = RsaPrivateKey::new(rng, 2048);
    let _ = RsaPublicKey::encrypt(&RsaPublicKey::default(), rng, b"x", rsa::Pkcs1v15Encrypt);
    let _ = ring::signature::RsaKeyPair::from_pkcs8(&[]);
    let _ = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, rng);
    let _ = SecretKey::random(rng);
    let _ = ed25519_dalek::SigningKey::generate(rng);
}
```

`decoys.rs` repeats calls in `//` and `"strings"`; `clean.rs` uses `Sha256`/`Aes256Gcm`.

```rust
// tests/rust_rules.rs
use std::fs;
use pqc_guard::scanner::engine::{scan_source, Language};

#[test]
fn finds_each_rust_primitive_once() {
    let src = fs::read_to_string("tests/fixtures/rust/vulnerable.rs").unwrap();
    let f = scan_source(Language::Rust, "vulnerable.rs", &src).unwrap();
    let got: Vec<_> = f.iter().map(|x| (x.rule_id.as_str(), x.primitive.as_str())).collect();
    assert_eq!(got, vec![
        ("pqc-rsa-keygen", "RSA-2048"),
        ("pqc-rsa-encrypt", "RSA"),
        ("pqc-rsa-sign", "RSA"),
        ("pqc-ecdh-exchange", "ECDH-P-256"),
        ("pqc-ecdsa-keygen", "ECDSA-P-256"),
        ("pqc-eddsa-keygen", "EdDSA"),
    ]);
}

#[test]
fn rust_decoys_and_clean_files_produce_nothing() {
    for name in ["decoys.rs", "clean.rs"] {
        let src = fs::read_to_string(format!("tests/fixtures/rust/{name}")).unwrap();
        assert!(scan_source(Language::Rust, name, &src).unwrap().is_empty(), "{name}");
    }
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test rust_rules`
Expected: FAIL — no findings.

- [ ] **Step 3: Add the Rust query patterns**

Match `call_expression` with `function: (scoped_identifier path: (identifier) @path name: (identifier) @method)` plus `#eq?`/`#any-of?` on path and method, e.g. `rsa` + `new`, `ephemeralprivatekey` is lowercase in tree-sitter? Match on the final path segment and method text, using `#match?` on the captured `@fn` text for patterns like `RsaPrivateKey::new`. Capture integer arguments as `@pqc_bits` and `agreement::ECDH_P256` as `@pqc_curve`.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test rust_rules --test engine`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rules/rust.scm tests/fixtures/rust tests/rust_rules.rs
git commit -m "feat: detect Rust asymmetric crypto"
```

---

### Task 7: Moderate rules — TLS config and SHA-1

**Files:**
- Modify: `rules/go.scm`, `rules/python.scm`, `rules/rust.scm`
- Create: `tests/fixtures/go/tls.go`, `tests/fixtures/python/tls.py`, `tests/fixtures/{go,python,rust}/sha1.*`
- Test: `tests/moderate_rules.rs`

**Interfaces:**
- Consumes: `scan_source`.
- Produces: `pqc.tls.classical` (Go, Python) and `pqc.sha1` (all three).

- [ ] **Step 1: Write the failing test**

```rust
// tests/moderate_rules.rs
use std::fs;
use pqc_guard::scanner::engine::{scan_source, Language};

fn scan(lang: Language, file: &str) -> Vec<String> {
    let src = fs::read_to_string(file).unwrap();
    scan_source(lang, file, &src).unwrap().into_iter().map(|f| f.rule_id).collect()
}

#[test]
fn go_tls_classical_curves_and_sha1_are_moderate() {
    let ids = scan(Language::Go, "tests/fixtures/go/tls.go");
    assert!(ids.contains(&"pqc-tls-classical".to_string()));
    let ids = scan(Language::Go, "tests/fixtures/go/sha1.go");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}

#[test]
fn python_ssl_context_and_sha1_are_moderate() {
    let ids = scan(Language::Python, "tests/fixtures/python/tls.py");
    assert!(ids.contains(&"pqc-tls-classical".to_string()));
    let ids = scan(Language::Python, "tests/fixtures/python/sha1.py");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}

#[test]
fn rust_sha1_is_moderate() {
    let ids = scan(Language::Rust, "tests/fixtures/rust/sha1.rs");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test moderate_rules`
Expected: FAIL — files/patterns missing.

- [ ] **Step 3: Write fixtures and patterns**

- Go `tls.go`: `cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}`; `sha1.go`: `sha1.Sum(data)`.
- Python `tls.py`: `ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)`; `sha1.py`: `hashlib.sha1(data).hexdigest()`.
- Rust `sha1.rs`: `let _ = Sha1::new();`.
- Queries: Go `composite_literal` typed `tls.Config` with a `CurvePreferences` keyed element; Python `call` whose function text matches `ssl.(SSLContext|create_default_context|wrap_socket)$`; SHA-1 by package/type selector (`sha1.New`/`sha1.Sum`, `hashlib.sha1`, `Sha1::new`/`Sha1::digest`).

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test moderate_rules --test engine`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rules tests/fixtures tests/moderate_rules.rs
git commit -m "feat: flag TLS config gaps and SHA-1"
```

---

### Task 8: Directory walker, ScanReport, severity filter

**Files:**
- Modify: `src/scanner/mod.rs`
- Test: `tests/walker.rs`

**Interfaces:**
- Consumes: `engine::{scan_with_parser, Language}`, `rules::Counts`.
- Produces:
  - `pub fn scan_directory(root: &Path) -> Result<ScanReport, ScanError>`
  - `pub fn filter_critical(report: &ScanReport) -> ScanReport` (keeps Critical findings, recomputes `counts` only; keeps `files_scanned`/`files_skipped`/`warnings`/`root`).
  - `#[derive(Debug, thiserror::Error)] pub enum ScanError { NotADirectory(String), Io(String) }`
  - `ScanReport { root, files_scanned, files_skipped, findings, warnings, counts }`, all `Serialize`.

- [ ] **Step 1: Write the failing walker tests**

```rust
// tests/walker.rs
use std::fs;
use std::path::Path;
use pqc_guard::scanner::{scan_directory, filter_critical};

fn tempdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("pqc-guard-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn scans_relative_paths_and_sorts_findings() {
    let dir = tempdir("sort");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/a.go"), "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n").unwrap();
    fs::write(dir.join("b.go"), "package b\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n").unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 2);
    assert_eq!(r.findings.len(), 2);
    assert_eq!(r.findings[0].file_path, "b.go");
    assert_eq!(r.findings[1].file_path, "sub/a.go");
    let again = scan_directory(&dir).unwrap();
    assert_eq!(r.findings, again.findings);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn skips_huge_binary_and_invalid_utf8_files() {
    let dir = tempdir("skip");
    fs::write(dir.join("huge.go"), "x".repeat(2 * 1024 * 1024)).unwrap();
    fs::write(dir.join("binary.go"), [0xff, 0xfe, 0x00, 0x9f]).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 0);
    assert_eq!(r.files_skipped, 2);
    assert_eq!(r.warnings.len(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ignores_vendor_directories_and_unsupported_files() {
    let dir = tempdir("vendor");
    fs::create_dir_all(dir.join("node_modules")).unwrap();
    fs::write(dir.join("node_modules/x.go"), "package x\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n").unwrap();
    fs::write(dir.join("notes.txt"), "rsa.GenerateKey(rand.Reader, 2048)").unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.files_scanned, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn empty_directory_is_a_valid_empty_report() {
    let dir = tempdir("empty");
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.counts.total, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn permission_denied_becomes_a_warning() {
    let uid = std::process::Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" { return; } // root can read anything
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("perm");
    let locked = dir.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(!r.warnings.is_empty());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn critical_filter_drops_moderate_and_recounts() {
    let dir = tempdir("filter");
    fs::write(dir.join("a.go"), "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048); sha1.Sum(nil) }\n").unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.counts.total, 2);
    let c = filter_critical(&r);
    assert_eq!(c.counts.total, 1);
    assert_eq!(c.counts.critical, 1);
    assert_eq!(c.counts.moderate, 0);
    fs::remove_dir_all(dir).unwrap();
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test walker`
Expected: FAIL — `scan_directory` missing.

- [ ] **Step 3: Implement the walker and report**

Use `ignore::WalkBuilder` with standard filters, no symlinks, and a `filter_entry` that drops directories named `node_modules`, `vendor`, `target`, `.venv`, `venv`, `dist`, `build`, `__pycache__`. Collect supported files, sort by path, then `par_iter().map_init(Parser::new, ...)`; check size before reading (1 MiB), `String::from_utf8` for UTF-8, `scan_with_parser`, and build warnings for every failed entry. Convert paths with `strip_prefix(root)`, `to_string_lossy`, `\\`→`/`. Sort findings and warnings. Compute counts (`by_language` a `BTreeMap`).

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test walker`
Expected: PASS, 6 tests.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml src/scanner tests/walker.rs
git commit -m "feat: add parallel directory scanner and report"
```

---

### Task 9: CycloneDX 1.6 CBOM serializer

**Files:**
- Create: `src/cbom/mod.rs`, `src/cbom/cyclonedx.rs`
- Modify: `src/lib.rs`
- Test: `tests/cbom.rs`

**Interfaces:**
- Consumes: `scanner::ScanReport`, `scanner::rules::RULES`.
- Produces:
  - `pub fn to_cbom(report: &ScanReport, timestamp: chrono::DateTime<chrono::Utc>) -> serde_json::Value`
  - `pub fn timestamp_now() -> chrono::DateTime<chrono::Utc>` (honors `SOURCE_DATE_EPOCH`, else `Utc::now()`).

Grouping: key by display primitive (`RSA-2048`, `ECDSA-P-256`, `TLS`); merge `cryptoFunctions` in a `BTreeSet`; union occurrences `{location, line, additionalContext}` deduped by `(location, line)`. Components sorted by `bom-ref`.

- [ ] **Step 1: Write the failing CBOM tests**

```rust
// tests/cbom.rs
use chrono::{TimeZone, Utc};
use pqc_guard::cbom::cyclonedx::to_cbom;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use pqc_guard::scanner::ScanReport;

fn finding(primitive: &str, risk: QuantumRisk, line: usize) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{line}"), fingerprint: format!("fp-{line}"), rule_id: "pqc-rsa-keygen".into(),
        file_path: "a.go".into(), line_start: line, line_end: line, language: "go".into(),
        primitive: primitive.into(), bits: None, curve: None, risk,
        code_snippet: "rsa.GenerateKey(...)".into(), nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
        recommended_crate_or_pkg: "crypto/mlkem".into(),
    }
}

fn report(findings: Vec<CryptoFinding>) -> ScanReport {
    ScanReport { root: "/repo".into(), files_scanned: 1, files_skipped: 0, findings,
        warnings: vec![], counts: Counts::default() }
}

#[test]
fn dedupes_algorithms_and_lists_occurrences() {
    let r = report(vec![finding("RSA-2048", QuantumRisk::Critical, 3), finding("RSA-2048", QuantumRisk::Critical, 9), finding("TLS", QuantumRisk::Moderate, 12)]);
    let bom = to_cbom(&r, Utc.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap());
    assert_eq!(bom["specVersion"], "1.6");
    let comps = bom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 2);
    let rsa = comps.iter().find(|c| c["name"] == "RSA-2048").unwrap();
    assert_eq!(rsa["cryptoProperties"]["assetType"], "algorithm");
    assert_eq!(rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0);
    assert_eq!(rsa["evidence"]["occurrences"].as_array().unwrap().len(), 2);
    let tls = comps.iter().find(|c| c["name"] == "TLS").unwrap();
    assert_eq!(tls["cryptoProperties"]["assetType"], "protocol");
    assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
}

#[test]
fn serial_number_is_stable_for_same_findings() {
    let a = to_cbom(&report(vec![finding("RSA-2048", QuantumRisk::Critical, 3)]), Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
    let b = to_cbom(&report(vec![finding("RSA-2048", QuantumRisk::Critical, 3)]), Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap());
    assert_eq!(a["serialNumber"], b["serialNumber"]);
    assert_eq!(a["metadata"]["timestamp"], "2026-01-01T00:00:00Z");
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test cbom`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the serializer**

Build the document with `serde_json::json!` and helper functions for slug, CBOM primitive, and nist level. `metadata.timestamp` uses `to_rfc3339_opts(chrono::SecondsFormat::Secs, true)`. `metadata.tools.components[0]` is `{type:"application", name:"pqc-guard", version: env!("CARGO_PKG_VERSION")}`; `metadata.component` is `{type:"application", "bom-ref":"scan-target", name:<root basename>}`. `serialNumber` = `urn:uuid:` + UUIDv5 over the sorted `bom-ref` list. TLS components use `protocolProperties` and no `algorithmProperties`.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test cbom`
Expected: PASS, 2 tests.

- [ ] **Step 5: Commit**

```bash
git add src/cbom src/lib.rs tests/cbom.rs
git commit -m "feat: emit CycloneDX 1.6 CBOM"
```

---

### Task 10: SARIF 2.1.0 serializer

**Files:**
- Create: `src/cbom/sarif.rs`
- Modify: `src/cbom/mod.rs`
- Test: `tests/sarif.rs`

**Interfaces:**
- Consumes: `ScanReport`, `RULES`.
- Produces: `pub fn to_sarif(report: &ScanReport, version: &str) -> serde_json::Value`.

- [ ] **Step 1: Write the failing SARIF tests**

```rust
// tests/sarif.rs
use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use pqc_guard::scanner::ScanReport;

fn report(path: &str, risk: QuantumRisk) -> ScanReport {
    ScanReport {
        root: "/repo".into(), files_scanned: 1, files_skipped: 0,
        findings: vec![CryptoFinding {
            id: "i".into(), fingerprint: "fp-1".into(), rule_id: "pqc-rsa-keygen".into(),
            file_path: path.into(), line_start: 7, line_end: 7, language: "go".into(),
            primitive: "RSA-2048".into(), bits: Some(2048), curve: None, risk,
            code_snippet: "x".into(), nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
            recommended_crate_or_pkg: "crypto/mlkem".into(),
        }],
        warnings: vec![], counts: Counts::default(),
    }
}

#[test]
fn maps_risk_to_sarif_level_and_keeps_fingerprint() {
    let critical = to_sarif(&report("a.go", QuantumRisk::Critical), "0.1.0");
    assert_eq!(critical["runs"][0]["results"][0]["level"], "error");
    assert_eq!(critical["runs"][0]["results"][0]["partialFingerprints"]["pqcGuard/v1"], "fp-1");
    assert_eq!(critical["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 7);
    let moderate = to_sarif(&report("a.go", QuantumRisk::Moderate), "0.1.0");
    assert_eq!(moderate["runs"][0]["results"][0]["level"], "warning");
}

#[test]
fn encodes_spaces_in_artifact_uris() {
    let s = to_sarif(&report("dir/a b.go", QuantumRisk::Critical), "0.1.0");
    assert_eq!(s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "dir/a%20b.go");
}

#[test]
fn declares_every_rule_once() {
    let s = to_sarif(&report("a.go", QuantumRisk::Critical), "0.1.0");
    let rules = s["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 12);
    let mut ids: Vec<_> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    ids.sort(); ids.dedup();
    assert_eq!(ids.len(), 12);
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test sarif`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the serializer**

One run, `tool.driver` with name/version/informationUri, `rules` from `RULES`, results from findings. Percent-encode `%`, space, `#`, `?` in the URI by hand. Region: `startLine`/`endLine` plus `startColumn: 1`.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test sarif`
Expected: PASS, 3 tests.

- [ ] **Step 5: Commit**

```bash
git add src/cbom tests/sarif.rs
git commit -m "feat: emit SARIF 2.1.0"
```

---

### Task 11: CLI — scan formats, output, exit codes

**Files:**
- Modify: `src/main.rs`
- Test: `tests/cli.rs`

**Interfaces:**
- Consumes: `scanner::{scan_directory, filter_critical}`, `cbom::{cyclonedx::{to_cbom, timestamp_now}, sarif::to_sarif}`.
- Produces: the `pqc-guard scan` and `pqc-guard mcp` commands. `mcp` stays a stub that prints an error until Task 13.

- [ ] **Step 1: Write the failing CLI tests**

```rust
// tests/cli.rs
use std::process::Command;

fn bin() -> Command { Command::new(env!("CARGO_BIN_EXE_pqc-guard")) }

#[test]
fn json_scan_reports_fixture_findings() {
    let out = bin().args(["scan", "tests/fixtures/go", "--format", "json"]).output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["findings"].as_array().unwrap().len() >= 7);
}

#[test]
fn fail_on_critical_returns_one_and_never_returns_zero() {
    let hit = bin().args(["scan", "tests/fixtures/go", "--format", "json", "--fail-on", "critical"]).output().unwrap();
    assert_eq!(hit.status.code(), Some(1));
    let dir = std::env::temp_dir().join(format!("pqc-guard-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let clean = bin().args(["scan", dir.to_str().unwrap(), "--format", "json", "--fail-on", "critical"]).output().unwrap();
    assert_eq!(clean.status.code(), Some(0));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cyclonedx_and_sarif_are_valid_json_with_expected_versions() {
    let bom = bin().args(["scan", "tests/fixtures/go", "--format", "cyclonedx"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bom.stdout).unwrap();
    assert_eq!(v["specVersion"], "1.6");
    let sarif = bin().args(["scan", "tests/fixtures/go", "--format", "sarif"]).output().unwrap();
    let s: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(s["version"], "2.1.0");
}

#[test]
fn missing_path_exits_two_and_writes_stderr_only() {
    let out = bin().args(["scan", "/definitely/not/here"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test cli`
Expected: FAIL — binary prints only the version.

- [ ] **Step 3: Implement the CLI**

`clap` derive with `Scan { path (default "."), --format (table|json|cyclonedx|sarif, default table), --output, --min-severity (all|critical), --fail-on (never|critical|any) }` and `Mcp`. `main() -> ExitCode`: scan, filter by severity, render, write to file or stdout, then apply `fail_on`. Table header `LOCATION RISK PRIMITIVE REPLACEMENT` plus a summary line. Errors print `error: ...` to stderr and return 2. Never write diagnostics to stdout.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test cli`
Expected: PASS, 4 tests.

- [ ] **Step 5: Commit**

```bash
git add src/main.rs tests/cli.rs
git commit -m "feat: add scan CLI with CycloneDX and SARIF output"
```

---

### Task 12: Playbooks and lookup

**Files:**
- Create: `playbooks/fips_203_mlkem.md`, `playbooks/fips_204_mldsa.md`, `src/playbook.rs`
- Modify: `src/lib.rs`
- Test: `tests/playbook.rs`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `pub enum Family { Kem, Signature }`
  - `pub fn lookup(language: &str, primitive: &str, mode: &str) -> Result<String, PlaybookError>`
  - `#[derive(Debug, thiserror::Error)] pub enum PlaybookError { UnknownLanguage(String), UnknownPrimitive(String), UnknownMode(String), MissingSection(String) }`
  - `pub fn families_for(primitive: &str) -> Result<Vec<Family>, PlaybookError>` (RSA → both, TLS → Kem, ECDH/DH → Kem, ECDSA/EdDSA/DSA → Signature).

Lookup returns the document intro, the requested section, and `\n\nRe-run scan_codebase to confirm the finding is gone.` For RSA, concatenate the KEM and signature sections with headings `## Key establishment recipe` and `## Signature recipe`. For TLS, append a note that certificate signatures follow FIPS 204.

- [ ] **Step 1: Write the failing playbook tests**

```rust
// tests/playbook.rs
use pqc_guard::playbook::lookup;

#[test]
fn every_language_family_and_mode_resolves_to_code() {
    for lang in ["go", "python", "rust"] {
        for (primitive, modes) in [("ECDH", ["hybrid", "pure"]), ("ECDSA", ["hybrid", "pure"])] {
            for mode in modes {
                let text = lookup(lang, primitive, mode).unwrap();
                assert!(text.contains("```"), "{lang} {primitive} {mode}");
                assert!(text.contains("scan_codebase"), "{lang} {primitive} {mode}");
            }
        }
    }
}

#[test]
fn rsa_returns_both_recipes_and_tls_notes_signatures() {
    let rsa = lookup("go", "RSA", "hybrid").unwrap();
    assert!(rsa.contains("Key establishment recipe"));
    assert!(rsa.contains("Signature recipe"));
    let tls = lookup("python", "TLS", "hybrid").unwrap();
    assert!(tls.contains("FIPS 204"));
}

#[test]
fn unknown_inputs_are_errors_not_prose() {
    assert!(lookup("java", "RSA", "hybrid").is_err());
    assert!(lookup("go", "AES", "hybrid").is_err());
    assert!(lookup("go", "RSA", "sideways").is_err());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test playbook`
Expected: FAIL — module missing.

- [ ] **Step 3: Write the playbooks**

Structure each file as `# intro`, then `## Go`, `## Python`, `## Rust`, each with `### ... (hybrid)` and `### ... (pure)` subsections containing prose and at least one fenced code block. Content requirements:
- FIPS 203: Go `crypto/mlkem` or CIRCL, Python `cryptography`, Rust `ml-kem`; hybrid `X25519MLKEM768` for TLS, pure ML-KEM-768 for internal services.
- FIPS 204: Go CIRCL `mldsa65`, Python `cryptography`, Rust `ml-dsa`; hybrid = dual-sign during transition, pure = ML-DSA-65 only; mention SLH-DSA (FIPS 205) as the hash-based option.
- Verify every API name against current docs (pkg.go.dev, PyPI `cryptography`, docs.rs) before writing. If an API is not available, say so in the prose and show the supported alternative; never invent a function.
- State that RSA appears in both playbooks.

- [ ] **Step 4: Implement `src/playbook.rs`**

`include_str!("../playbooks/fips_203_mlkem.md")` and the 204 file. Parse line-by-line: intro = before first `## `; language section = from a line whose trim equals `## <Language>` until the next `## `; subsection = from a `### ` line ending in `(<mode>)` until the next `### ` or `## `. Normalize language to lowercase and accept `go|python|rust` only. Return `MissingSection` if a heading is absent.

- [ ] **Step 5: Run to verify it passes**

Run: `cargo test --test playbook`
Expected: PASS, 3 tests.

- [ ] **Step 6: Commit**

```bash
git add playbooks src/playbook.rs src/lib.rs tests/playbook.rs
git commit -m "feat: embed FIPS 203/204 playbooks and lookup"
```

---

### Task 13: MCP stdio server with two tools

**Files:**
- Create: `src/mcp/tools.rs`
- Modify: `src/mcp/mod.rs`, `src/main.rs`
- Test: `tests/mcp_tools.rs`

**Interfaces:**
- Consumes: `scanner::scan_directory`, `scanner::filter_critical`, `playbook::lookup`.
- Produces:
  - `pub struct ScanRepoRequest { pub path: String, pub severity: Option<String> }`
  - `pub struct GetRemediationRecipeRequest { pub language: String, pub primitive: String, pub mode: String }`
  - `pub fn scan_codebase_impl(req: &ScanRepoRequest) -> Result<String, String>`
  - `pub fn get_recipe_impl(req: &GetRemediationRecipeRequest) -> Result<String, String>`
  - `pub async fn run_mcp() -> anyhow::Result<()>`
  - `#[derive(Clone)] pub struct PqcServer;` with `#[tool_router]` methods `scan_codebase` and `get_pqc_remediation_recipe`.

- [ ] **Step 1: Write the failing tool tests**

```rust
// tests/mcp_tools.rs
use pqc_guard::mcp::tools::{get_recipe_impl, scan_codebase_impl, GetRemediationRecipeRequest, ScanRepoRequest};

#[test]
fn scan_tool_returns_json_and_rejects_bad_severity() {
    let req = ScanRepoRequest { path: "tests/fixtures/go".into(), severity: None };
    let json = scan_codebase_impl(&req).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["findings"].as_array().unwrap().len() >= 7);

    let critical = scan_codebase_impl(&ScanRepoRequest { path: "tests/fixtures/go".into(), severity: Some("critical".into()) });
    assert!(critical.is_ok());

    let bad = scan_codebase_impl(&ScanRepoRequest { path: "tests/fixtures/go".into(), severity: Some("severe".into()) });
    assert!(bad.is_err());
    let missing = scan_codebase_impl(&ScanRepoRequest { path: "/nope".into(), severity: None });
    assert!(missing.is_err());
}

#[test]
fn recipe_tool_returns_the_matching_section() {
    let go = get_recipe_impl(&GetRemediationRecipeRequest { language: "go".into(), primitive: "ECDSA".into(), mode: "pure".into() }).unwrap();
    assert!(go.contains("ML-DSA-65"));
    let bad = get_recipe_impl(&GetRemediationRecipeRequest { language: "go".into(), primitive: "RSA".into(), mode: "wrong".into() });
    assert!(bad.is_err());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --test mcp_tools`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the tools**

Use the current rmcp 3.12 API:

```rust
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_handler, tool_router,
    ErrorData as McpError, ServerHandler, ServiceExt,
};
```

`scan_codebase` validates `severity` (`all`/`critical`), runs `scan_codebase_impl` in `tokio::task::spawn_blocking`, and returns `CallToolResult::success(vec![ContentBlock::text(json)])`; failures return `CallToolResult::error(vec![ContentBlock::text(msg)])`. `get_pqc_remediation_recipe` calls `get_recipe_impl` the same way. `#[tool_handler(name = "pqc-guard", version = "0.1.0", instructions = "Use scan_codebase first ...")]` on `impl ServerHandler for PqcServer {}`. `run_mcp` uses `PqcServer.serve(rmcp::transport::stdio()).await?.waiting().await?`.

Wire `Command::Mcp` in `main.rs` to `tokio::runtime::Runtime::new()?.block_on(pqc_guard::mcp::run_mcp())`.

- [ ] **Step 4: Run to verify it passes**

Run: `cargo test --test mcp_tools`
Expected: PASS, 2 tests. Then `cargo run -- mcp` must start and wait on stdin without printing to stdout; close stdin to exit.

- [ ] **Step 5: Commit**

```bash
git add src/mcp src/main.rs tests/mcp_tools.rs
git commit -m "feat: serve scan and remediation tools over MCP stdio"
```

---

### Task 14: README, MCP example, final verification

**Files:**
- Create: `README.md`, `examples/mcp.json`
- Modify: any file flagged by `cargo fmt`/`clippy`

**Interfaces:**
- Consumes: everything.
- Produces: user-facing docs and a green build.

- [ ] **Step 1: Write `README.md`**

Sections: what it does, install (`cargo install --path .`), `pqc-guard scan .` examples for table/json/CBOM/SARIF, exit codes, `--fail-on` CI example, MCP setup (`examples/mcp.json`), tool descriptions, supported languages/rules, limitations (no `verify`/baseline yet, no X.509, no AES key-size inference, no Ed25519 *usage* detection beyond keygen), and a note that recommendations are migration guidance, not certification.

- [ ] **Step 2: Write `examples/mcp.json`**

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

- [ ] **Step 3: Run the full verification**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: all commands exit 0; every test passes.

- [ ] **Step 4: Fix anything the gates find and re-run**

Apply `cargo fmt` and address clippy lints without changing behavior. Re-run the three commands until green.

- [ ] **Step 5: Commit**

```bash
git add README.md examples/mcp.json
git add -u
git commit -m "docs: add usage, MCP config, and limitations"
```

---

## Self-Review Notes

- **Spec coverage:** CLI formats (Tasks 9–11), MCP tools (13), playbooks (12), rules for all three languages (4–7), determinism (3, 8), walker safety (8), CBOM/SARIF (9, 10), docs (14).
- **Deliberate trims:** AES-128 and SHA-256 detection dropped for signal quality; Python `.sign()` dropped for false positives. The design doc records these.
- **Interface consistency:** `CryptoFinding` field names are used identically in Tasks 2–13; `filter_critical` is introduced in Task 8 and used in Tasks 11/13; `to_cbom`/`to_sarif` signatures match their tests.

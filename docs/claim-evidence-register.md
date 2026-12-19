# Claim-to-evidence register

This register is the single inventory of material public claims about pqc-guard. Each claim
names its status and the code, test, CI job or artifact that supports it. Wording on
`docs/index.html`, `README.md`, `docs/capability-matrix.md`, `docs/production-checklist.md`
and the pricing table must match this register.

Status values: **Implemented**, **Limited**, **Experimental**, **Planned**, **Not certified**.

Last reviewed: 2026-12-18, scanner `0.7.0` (v0.7.0 release run 50140105220 success at commit ee1b38b1; v0.6.1 baseline at commit 7a37897b, release run 49655007794 success).

## Product and detection

| Public claim | Status | Evidence |
|---|---|---|
| Deterministic AST scanning | Implemented | `src/scanner/engine.rs` tree-sitter queries; `tests/go_rules.rs`, `tests/python_rules.rs`, `tests/rust_rules.rs`, `tests/java_rules.rs`, `tests/cpp_rules.rs` |
| 5 source languages: Go, Python, Rust, Java, C++ | Implemented | same tests; corpus harness `tests/corpus.rs` |
| Secret scanning with 9 rules | Implemented | `src/scanner/secrets.rs`; `tests/secret_leakage.rs` |
| Findings redact the secret value | Implemented | `CryptoFinding::redacted_snippet`; canary tests assert no canary in JSON/SARIF/CBOM/MCP output (`tests/redaction_canary.rs`) |
| Occurrence-scoped suppressions (fingerprint, auditable) | Limited | `--suppress <json>` loads fingerprint (+ optional rule_id/reason) suppressions; accepts v1 object (`version:1,suppressions:[...]`) or legacy array; applied findings recorded in report `suppressed` and warning count (`src/scanner/mod.rs`, `tests/redaction_canary.rs`); default filename convention documented (`.pqc-guard-suppress.json`), no auto-discovery |
| Occurrence-level finding identity | Implemented | offset-aware fingerprints; same-line distinct-match tests in `tests/secret_leakage.rs` and `tests/baseline.rs` |
| X.509, lockfile and binary scanning | Limited | heuristic helpers in `src/scanner/{certs,deps,binary}.rs`; not a full dependency resolver or disassembler |
| TLS endpoint scanning | Limited | `src/scanner/tls_endpoint.rs` parses `openssl s_client`; reports version/cipher/group and an explicit indeterminate state; canned TLS 1.2/1.3 tests; live observed matrix (`docs/tls-live-matrix.md`, 2026-12-16) including forced TLS1.2/1.3 and hybrid X25519MLKEM768; not a protocol implementation audit |
| Precision/recall measured on a labelled corpus | Limited | `tests/corpus.rs` prints TP/FP/TN/FN per rule and aggregate (corpus v1); `docs/corpus-metrics-v1.json` records 39 TP/0 FP/10 TN/0 FN on fixture corpus (scanner 0.6.0). CI runs it; fixture-corpus only, not a real-world precision/recall claim. |
| Multi-million-line / millisecond performance | Not claimed | removed from public copy; see `docs/benchmark.md` for the reproducible benchmark that replaced it |

## Exports and CI

| Public claim | Status | Evidence |
|---|---|---|
| CycloneDX 1.6 CBOM | Implemented | `src/cbom/cyclonedx.rs`; schema pinned in `.github/schemas/`; `tests/cbom.rs` |
| SARIF 2.1.0 | Implemented | `src/cbom/sarif.rs`; schema pinned in `.github/schemas/`; `tests/sarif.rs` |
| Independent consumers can parse exports | Implemented | `scripts/independent_consumer.py` (sarif-tools, cyclonedx-python-lib) in CI |
| Partial coverage is visible | Implemented | `ScanReport.partial`, warnings in CBOM metadata and SARIF invocations; `ci`/`verify` exit 2 with an "inconclusive" error instead of passing on partial scans; `tests/walker.rs`, `tests/{cbom,sarif,cli}.rs` |
| Baseline diff and `ci --baseline` gate | Implemented | `src/baseline.rs`; `tests/baseline.rs`; partial-coverage rejection in `tests/cli.rs` |
| GitHub Action | Implemented | `action.yml`; pinned by full commit SHA in README |
| GitLab CI integration | Implemented | `.gitlab/ci/components/pqc-guard/component.yml` (GitLab CI component) and `.gitlab-ci.yml.template` (standalone); downloads release binary or builds from source, runs scan, emits SARIF, uploads to GitLab SAST report and artifacts; gated by baseline or fail-on threshold |
| pqc-guard aggregate CLI | Implemented | `src/scanner/aggregate.rs`, `src/main.rs`; shared image budget/deadline, per-image isolation, shared-layer detection and merged CycloneDX SBOM with provenance; `cargo test --offline` (65 tests pass); `cargo clippy --all-targets -- -D warnings`; `./scripts/check-version-consistency.sh` |

## MCP

| Public claim | Status | Evidence |
|---|---|---|
| MCP server over stdio with scan + recipe tools | Implemented | `src/mcp/`; tool handlers exercised by `cargo test` |
| Workspace-root allow-list | Implemented | `PQC_GUARD_WORKSPACE_ROOTS` is mandatory; traversal and symlink tests in `src/mcp/tools.rs` |
| fd/openat-rooted file opens (TOCTOU mitigation) | Limited | Unix file reads use dirfd + component `openat(O_NOFOLLOW|O_CLOEXEC)`, fd metadata/inode checks and Linux `/proc/self/fd` containment (`src/scanner/mod.rs`, `src/scanner/binary.rs`); directory enumeration uses fd/openat dirfds with `openat(O_DIRECTORY|O_NOFOLLOW)` descent and `/proc/self/fd` containment verification (`src/scanner/mod.rs`); concurrent symlink-swap race fixtures pass (`tests/walker.rs`, `src/scanner/mod.rs` unit tests). Non-Linux falls back to path-based `read_dir`. |
| Bounded scan/output budgets | Limited | `ScanLimits`, `PQC_GUARD_MCP_MAX_OUTPUT_BYTES`; budgets enforced in walk/read paths; sparse/size-change/aggregate-budget/concurrency tests pass (`tests/walker.rs`). Formal peak-memory benchmark added (`scripts/benchmark.py` records peak RSS via `/usr/bin/time -v`; results in `docs/benchmark-results.json`; 1,000-file corpus median peak RSS ~18 MiB). |
| Migration recipes are NIST-informed guidance | Implemented | `playbooks/fips_203_mlkem.md`, `playbooks/fips_204_mldsa.md` |
| "Verified NIST-compliant" or certified recipes | Not claimed | recipes are guidance, not a conformance certificate |
| Auto-remediation / automated PR bot (Enterprise tier) | Implemented | `src/dashboard/remediation.rs` + `github.rs`; `api.rs` `pr_remediation_create` requires `Tier::Enterprise`; integration test asserts viewer rejection (`tests/dashboard_tenant_isolation.rs`) |

## Dashboard and billing

| Public claim | Status | Evidence |
|---|---|---|
| Optional self-hosted dashboard | Experimental | `src/dashboard/`; `cargo test --features dashboard` |
| Authentication required for exposed deployments | Implemented | global auth middleware; route-by-route 401 tests in `src/dashboard/api.rs` |
| Non-loopback bind fails closed without a token | Implemented | `src/dashboard/config.rs`; startup validation in `src/bin/dashboard.rs` |
| Per-tenant organization isolation | Implemented | `PQC_DASHBOARD_TENANTS`; tenant-scoped storage queries; storage/API integration tests in `tests/dashboard.rs` and `tests/dashboard_tenant_isolation.rs` |
| Drift tracking, timeline, webhook alerts | Implemented | `src/dashboard/api.rs`, `src/dashboard/storage.rs` |
| OIDC SSO | Implemented | `src/dashboard/sso.rs`; state nonce issuance/consumption/expiry tests |
| SAML SSO | Limited | `src/dashboard/sso.rs` exposes SAML config/metadata/login/ACS/verify routes; ACS verifies XML signatures (XmlSec), consumes the one-time AuthnRequest nonce for org binding (RelayState is not trusted), validates audience and `NotOnOrAfter`, and issues a viewer-scoped dashboard token; covered by 11 unit tests including forged-nonce, wrong-audience and expired-assertion rejection; no full SP signing or production IdP conformance matrix |
| RBAC and audit logging | Limited | per-tenant admin/viewer roles (`tenant_roles`/`require_admin`); append-only ingest audit file exists; no full RBAC policy model or audit UI |
| Stripe checkout / tier lookup | Limited | `src/dashboard/billing.rs`; no Stripe webhook |
| Paystack payments | Implemented | `src/dashboard/paystack.rs`; HMAC-SHA512 signature, amount/currency/status and tenant checks |
| Production-hardened / 24/7 hosted SLA | Not claimed | dashboard is self-hosted and experimental; no SLA |

## Release and trust

| Public claim | Status | Evidence |
|---|---|---|
| Immutable Action pinning | Implemented | every third-party `uses:` in `.github/workflows/*.yml` and `action.yml` has a 40-char SHA |
| Build provenance attestations | Implemented | `actions/attest-build-provenance` in `release.yml` |
| Provenance verified against expected identity before publish | Implemented | release job runs `gh attestation verify` with `--repo`, `--signer-workflow`, `--source-digest`, `--source-ref`. v0.7.0 release run 50140105220 (tag commit ee1b38b1) succeeded; all six assets independently verified with `gh attestation verify` exit 0 and `scripts/verify-release.py` passed for both targets (`docs/release-evidence-v0.7.0.md`). v0.6.1 release run 49655007794 (tag commit 7a37897b) succeeded and was likewise verified (`docs/release-evidence-v0.6.1.md`). |
| SBOM tied to the exact release archive | Implemented | `scripts/bind-sbom.py`, `scripts/create-release-manifest.py`, `scripts/verify-release.py`; negative tests in `scripts/test_release_verification.py`; v0.7.0 SBOMs contain 344 packages each and bind the archive SHA-256 (`docs/release-evidence-v0.7.0.md`) |
| Tampered artifact fails | Implemented | `test_modified_artifact_fails_even_if_archive_is_rewritten`, `test_modified_artifact_fails_when_adjacent_sbom_is_rewritten` |
| Version metadata consistency | Implemented | `scripts/check-version-consistency.sh` in CI and release gates |
| Consumer verification instructions | Implemented | `docs/release-verification.md` |
| CI schema/provenance checks green on main (commit e3f4aa5a) | Implemented | GitHub Actions CI run 49599678498 success (schema hash, release-verification tests, validator install, schema validation, invalid-fixture rejection, independent consumer); gitleaks failure on that commit was an intentional canary false positive, fixed by `.gitleaks.toml` allowlist |
| Labelled detection corpus metrics (per-rule TP/FP/TN/FN) | Limited | `tests/corpus.rs` (versioned corpus v1, per-rule accounting), `docs/corpus-metrics-v1.json` (reproducible report: 54 TP / 0 FP / 13 TN / 0 FN across AST, secret, certificate and dependency rule families; not real-world precision/recall) |

## Certification, compliance and commercial terms

| Public claim | Status | Evidence |
|---|---|---|
| SOC 2 Type II | Not certified | no report; do not claim |
| ISO 27001 | Not certified | no certificate; do not claim |
| FIPS 203/204/205 validated module | Not certified | pqc-guard reports algorithms and links NIST guidance; it is not a validated cryptographic module |
| FedRAMP / DORA / NIS2 compliance export | Implemented | `src/dashboard/compliance.rs` maps findings to NIST/FedRAMP/DORA/NIS2 controls with compliant/at_risk/not_applicable status; HMAC-SHA256 signed evidence packs are served at `/api/compliance/:framework/evidence-pack` and fail closed when `EVIDENCE_SIGNING_SECRET` is missing or weak; control catalogue is at `/api/compliance/frameworks`; covered by `tests/compliance.rs` (10 tests) |
| Global-admin tier changes | Implemented | `src/dashboard/api.rs` `set_tier` requires `require_global_admin`; tenant admins cannot grant themselves paid tiers; payment webhook/signed payment changes remain constrained |
| SSRF-safe OIDC issuers | Implemented | `src/dashboard/sso.rs` validates configured issuers and rejects loopback, private, link-local, metadata and otherwise unsafe destinations at login and callback |
| MSA, DPA, SLA, named security contact | Planned | templates not shipped; do not present as included |
| Team/Enterprise pricing and trials | Planned | dashboard billing exists, but no published trial or contract terms |
| Testimonial / customer outcome | Not claimed | no attributable customer quote; removed from landing copy |
| Apache-2.0 / MIT license | Implemented | `LICENSE-MIT`, `LICENSE-APACHE`, `Cargo.toml` |

## Review process

- CI runs `scripts/check-version-consistency.sh`, the release-verification tests, the corpus
  metrics and both test suites.
- At release time, compare `docs/index.html`, `README.md`, this register and
  `docs/capability-matrix.md`; update all four in the same change.
- If a claim cannot be linked to evidence, mark it **Planned** or remove it.

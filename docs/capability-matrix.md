# pqc-guard Capability Matrix

Status key: **Implemented** (code + tests), **Limited** (partial coverage),
**Experimental** (scaffolding), **Planned** (not yet), **Externally certified** (third-party
certificate or attestation available).

Every row links to the code, test or CI job that supports the claim. See
`docs/claim-evidence-register.md` for the public-copy inventory and the wording used on the
website and README.

| Claim | Status | Evidence |
|---|---|---|
| AST scanning for Go, Python, Rust, Java, C++ (5 source languages) | Implemented | `src/scanner/engine.rs`, `tests/{go,python,rust,java,cpp}_rules.rs` |
| Labelled precision/recall corpus | Implemented | `tests/corpus.rs` (per-rule TP/FP/TN/FN; corpus v1, scanner version in output; covers AST, secret, certificate and dependency rule families) |
| Secret scanning (9 rules, redacted) | Implemented | `src/scanner/secrets.rs`, `tests/secret_leakage.rs`; PEM certificate/key files are also scanned for secrets and redacted (`tests/redaction_canary.rs`) |
| CycloneDX 1.6 CBOM export | Implemented | `src/cbom/cyclonedx.rs`, `tests/cbom.rs`, pinned schema + independent consumer in CI |
| SARIF 2.1.0 export | Implemented | `src/cbom/sarif.rs`, `tests/sarif.rs`, pinned schema + independent consumer in CI |
| Partial-coverage reporting | Implemented | `ScanReport.partial`, warnings in CBOM/SARIF, `tests/walker.rs` |
| Baseline diff / CI gate | Implemented | `src/baseline.rs`, `tests/baseline.rs`; partial scans make `ci`/`verify` exit 2 (`tests/cli.rs`) |
| Fingerprint-scoped suppressions (`--suppress`) | Limited | `src/scanner/mod.rs`, `tests/redaction_canary.rs`; v1 JSON schema (`version`+`suppressions`) or legacy array; auditable in report; no auto-discovery policy yet |
| MCP server (stdio, explicit workspace roots) | Limited | `src/mcp/`; explicit workspace-root authz + boundary tests (`src/mcp/tools.rs`). File reads use fd/openat+O_NOFOLLOW+containment checks; directory enumeration uses fd/openat dirfds with O_NOFOLLOW descent and /proc/self/fd containment checks (`src/scanner/mod.rs`); concurrent swap race fixtures pass. |
| Bounded scanning (files, bytes, runtime, binary cap) | Implemented | `ScanLimits`, `src/scanner/binary.rs`, `tests/walker.rs`; formal peak-memory benchmark in `scripts/benchmark.py` (`docs/benchmark.md`) |
| X.509 certificate and dependency-lockfile scanning | Limited | `src/scanner/certs.rs`, `src/scanner/deps.rs`; heuristic, not full SBOM resolution |
| ELF/Mach-O/PE binary marker scanning | Limited | `src/scanner/binary.rs`; marker strings only, no disassembly |
| TLS endpoint probe (version, cipher, negotiated group) | Limited | `src/scanner/tls_endpoint.rs`, `docs/tls-coverage.md`, `docs/tls-live-matrix.md`; reports indeterminate when the group is absent; live matrix observed on 2026-12-16 |
| Dashboard authentication (fail-closed) | Implemented | `src/dashboard/api.rs`, `src/dashboard/config.rs`, `tests/dashboard.rs` |
| Per-tenant token isolation | Implemented | `PQC_DASHBOARD_TENANTS`, route-by-route tests in `src/dashboard/api.rs` |
| Multi-tenant dashboard UI | Experimental | `src/dashboard/ui.rs`; token-scoped, org overview, compliance export, role-based access (admin/viewer) |
| OIDC SSO | Implemented | `src/dashboard/sso.rs`; state nonce issue/consume/expiry tests |
| SAML SSO | Limited | `src/dashboard/sso.rs`; ACS verifies XML signatures (XmlSec), enforces one-time request nonce, audience and expiry checks, and issues a viewer-scoped session token; no full SP signing or IdP conformance matrix |
| Stripe checkout and tier lookup | Limited | `src/dashboard/billing.rs`; no Stripe webhook, tier changes are admin-driven |
| Paystack initialize/verify/signed webhook | Implemented | `src/dashboard/paystack.rs`, signature/amount/tenant tests |
| Drift alerts and audit log | Implemented | `src/dashboard/api.rs`; optional webhook URL and append-only audit file |
| Air-gapped vendor packaging | Implemented | `Dockerfile.airgap`, `vendor/`, `scripts/airgap-bundle.sh` |
| Release provenance verification | Implemented | `release.yml` attest + identity-checked verify gate, `scripts/verify-release.py`, `docs/release-verification.md`; v0.7.0 run 50140105220 verified all six assets (`docs/release-evidence-v0.7.0.md`) |
| Artifact-bound SPDX SBOM | Implemented | `scripts/bind-sbom.py`, `scripts/test_release_verification.py`; v0.7.0 SBOMs bind the archive SHA-256 (`docs/release-evidence-v0.7.0.md`) |
| Version consistency | Implemented | `scripts/check-version-consistency.sh` in CI |
| GitLab CI integration | Implemented | `.gitlab/ci/components/pqc-guard/component.yml` (reusable component) and `.gitlab-ci.yml.template` (standalone template); downloads release binary or builds from source, runs scan, emits SARIF, uploads to GitLab SAST report and artifacts; gated by baseline or fail-on threshold |
| pqc-guard aggregate CLI | Implemented | `src/scanner/aggregate.rs`, `src/main.rs`; shared budget/deadline, per-image isolation, shared-layer detection and merged CycloneDX SBOM with image/layer provenance; `cargo test --offline` (65 tests pass); `cargo clippy --all-targets -- -D warnings`; `./scripts/check-version-consistency.sh` |
| Automated PR remediation bot (Enterprise tier) | Implemented | `src/dashboard/remediation.rs` (conservative transforms), `src/dashboard/github.rs` (branch/commit/PR via GitHub API), `src/dashboard/api.rs` `pr_remediation_create` gated by `billing::require_min_tier(Enterprise)`; opens a real pull request from a `pqc-bot/*` branch. `tests/dashboard_tenant_isolation.rs` asserts viewers cannot trigger it. |
| Compliance export (NIST/FedRAMP/DORA/NIS2) | Implemented | `src/dashboard/compliance.rs`; signed framework control assessments via `/api/compliance/:framework/evidence-pack`; HTTP evidence endpoints fail closed without a strong `EVIDENCE_SIGNING_SECRET`; 10 tests in `tests/compliance.rs` |
| Global-admin tier changes | Implemented | `src/dashboard/api.rs`; `set_tier` requires global-admin authorization; tenant admins cannot grant paid tiers |
| SSRF-safe OIDC issuers | Implemented | `src/dashboard/sso.rs`; login/callback issuer validation rejects loopback, private, link-local and metadata destinations |
| SOC 2 / ISO 27001 certification | Not certified | no audit report; not claimed |
| 4-hour critical SLA | Planned | not contractually offered |
| MSA / DPA | Planned | legal templates not shipped |

See also `docs/claim-evidence-register.md`, `docs/landing-page.md` and
`docs/production-checklist.md`. Website, README and this matrix are reviewed together in CI
through `scripts/check-version-consistency.sh` and the release checklist.

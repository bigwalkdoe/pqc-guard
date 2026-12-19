# pqc-guard — Landing Page Copy

Source-of-truth copy for the public site. Statuses must match
`docs/capability-matrix.md` and `docs/claim-evidence-register.md`.

## Hero (above the fold)

**Headline:** Find and fix quantum-vulnerable cryptography before your next audit.

**Subheadline:** NIST is deprecating RSA and ECC by 2030/2035 and "harvest now, decrypt later"
makes waiting risky. pqc-guard scans source trees with deterministic AST rules, generates
CycloneDX CBOMs, and gives your AI coding agents NIST FIPS 203/204 migration guidance so you
can remediate with evidence, not guesswork.

**Primary CTA (developers):** `cargo install pqc-guard` — scan your repo locally
**Secondary CTA (security leaders):** Request a 15-min Architecture Review

**Trust bar:** "Apache 2.0 Core • Zero-Telemetry Local Execution • NIST FIPS 203/204 Migration Guidance • CycloneDX CBOM & SARIF Ready"

## Section 1 — For developers

pqc-guard scans your source tree and tells you exactly where classical cryptography is used.

- **AST-accurate, not regex.** Tree-sitter queries catch real call sites, not comments or
  strings. No false positives from `// rsa.GenerateKey(...)` in a doc comment.
- **Line-precise findings.** Every hit comes with file, line range, the exact snippet and the
  NIST replacement primitive (e.g. "ML-KEM-768 (FIPS 203)").
- **Drop-in CI gate.** `pqc-guard ci --baseline` blocks new RSA/ECC from merging while
  letting you burn down legacy debt incrementally.
- **MCP server for your IDE.** Run `pqc-guard mcp` inside Cursor, Claude Code or Windsurf
  and get NIST migration recipes inline, right where you write code. Recipes are guidance,
  not a conformance certification.
- **Secret scanning.** Gitleaks-style detection of AWS keys, GitHub tokens, private keys,
  JWTs and hardcoded passwords, with values redacted in every export.
- **Free to evaluate.** Proprietary license; commercial use requires a key. No sign-up, no API key, no telemetry.

## Section 2 — For security leaders

pqc-guard turns a manual inventory into a reproducible record.

**Current capabilities:**
- **CBOM and SARIF export.** CycloneDX 1.6 and SARIF 2.1.0 output validated against pinned
  official schemas in CI.
- **Baseline diffing.** `pqc-guard ci --baseline` fails only on new findings.
- **TLS endpoint probe.** Reports negotiated version, cipher and key-exchange group, and an
  explicit indeterminate state when the group is not exposed.
- **pqc-guard aggregate CLI.** Scans many container images under one shared budget,
  produces per-image results, shared-layer deduplication, and a merged CycloneDX 1.6 SBOM
  with provenance (`pqc-guard aggregate [PATHS]... [--image REF]... [--format table|json|cyclonedx]`).
- **Optional self-hosted dashboard.** Token-scoped tenant isolation, drift tracking and
  webhook alerts; OIDC SSO (GA).

**Shipped in the optional dashboard:** NIST/FedRAMP/DORA/NIS2 compliance evidence packs and
automated PR remediation that opens pull requests via GitHub (Enterprise tier). **Planned
capabilities:** org-wide CBOM aggregation,
runtime and container scanning, SAML/RBAC conformance testing, and commercial support. SAML
assertions are signature-checked, audience/expiry-checked and bound to a one-time login nonce;
federated sessions are viewer-scoped. Full IdP conformance is not claimed and none of these are
contractually offered.

## Section 3 — How it works

1. **Scan.** `pqc-guard scan .` walks your tree, parses Go/Python/Rust/Java/C++ with
   Tree-sitter, and emits findings with file, line, primitive and NIST replacement.
2. **Baseline.** `pqc-guard scan . --format json -o baseline.json` captures the current
   state. Commit it.
3. **Gate.** `pqc-guard ci . --baseline baseline.json` fails only on *new* findings. Legacy
   debt stays visible but does not block PRs.
4. **Report.** Export CycloneDX 1.6 CBOM or SARIF 2.1.0 for your audit trail or compliance
   tooling.
5. **Remediate.** Use the MCP server in your IDE for inline NIST migration recipes.

## Section 4 — Feature comparison

| Capability | Community (Free) | Team | Enterprise |
|---|---|---|---|
| Local AST scanner (Go/Python/Rust/Java/C++) | Yes | Yes | Yes |
| CycloneDX CBOM / SARIF export | Yes | Yes | Yes |
| Single-repo CI gate + baseline diffing (CLI) | Yes | Yes | Yes |
| IDE MCP server (migration recipes) | Yes | Yes | Yes |
| Managed multi-repo dashboard & drift tracking | No | Yes | Yes |
| PR automation / team workflow controls | No | Yes | Yes |
| Air-gapped / VPC self-hosted packaging | Yes | Yes | Yes |
| SAML SSO + RBAC | No | No | Yes |

Shipped (v0.7): `pqc-guard aggregate` CLI scans many container images under one shared budget, deduplicates shared layers, and emits a merged CycloneDX 1.6 SBOM with provenance. Roadmap (v0.7–v1.0): SAML IdP conformance matrix, runtime/container scanning, org-wide CBOM aggregation, published MSA/DPA/SLA templates. Compliance evidence packs, automated PR remediation (opens pull requests via GitHub, Enterprise tier) and nonce-bound, audience-checked SAML login are already shipped in the optional dashboard.

## Section 5 — FAQ

**Q: Does pqc-guard send my code anywhere?**
No. Source scanning is local. The open-source CLI makes no network calls during a scan.

**Q: What languages are supported?**
Go, Python, Rust, Java and C++ source files, plus X.509 certificate files, dependency
lockfiles and ELF/Mach-O/PE binaries (limited heuristics).

**Q: How is this different from Semgrep or CodeQL?**
Semgrep and CodeQL are general-purpose. pqc-guard is purpose-built for post-quantum
migration: every finding maps to a specific NIST FIPS 203/204 replacement, and the
baseline-diffing model is designed for incremental migration across repositories without
breaking CI.

**Q: Can I run this in CI without a license?**
Yes. The Community Edition is free and includes single-repo CI gating. No sign-up required.

## Footer

pqc-guard — Post-quantum crypto, found and fixed.
GitHub · Docs · Book a demo

Proprietary licensed. © 2026.
EOF
echo done
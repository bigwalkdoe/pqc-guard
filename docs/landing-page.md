# pqc-guard — Landing Page Copy

## Hero (above the fold)

**Headline:** Find the quantum-vulnerable crypto hiding in your codebase — before an auditor does.

**Subheadline:** pqc-guard is a deterministic scanner for Go, Python, and Rust that pinpoints every RSA, ECC, and DH call site, maps it to its NIST FIPS 203/204 replacement, and emits a CycloneDX CBOM your security team can actually use.

**Primary CTA (developers):** `cargo install pqc-guard` — scan your repo in 30 seconds
**Secondary CTA (security leaders):** Book a 20-minute compliance walkthrough

**Trust bar:** "Zero network calls. Zero telemetry. Runs entirely on your laptop or in your CI runner."

---

## Section 1 — For developers (top of funnel)

### You already know RSA and ECDSA are on borrowed time.

NIST deprecated them. Your auditor will ask. The migration to ML-KEM and ML-DSA is inevitable — the only question is whether you find the call sites now or during a fire drill.

**pqc-guard scans your source tree in seconds and tells you exactly where.**

- **AST-accurate, not regex.** Tree-sitter queries catch real call sites, not comments or strings. No false positives from `// rsa.GenerateKey(...)` in a doc comment.
- **Line-precise findings.** Every hit comes with file, line range, the exact snippet, and the NIST replacement primitive (e.g., "ML-KEM-768 (FIPS 203)").
- **Drop-in CI gate.** `pqc-guard ci --baseline` blocks new RSA/ECC from merging while letting you burn down legacy debt incrementally.
- **MCP server for your IDE.** Run `pqc-guard mcp` inside Cursor, Claude Code, or Windsurf and get FIPS 203/204 migration playbooks inline, right where you write code.
- **Free forever.** Apache 2.0 / MIT. No sign-up, no API key, no telemetry.

```bash
cargo install pqc-guard
pqc-guard scan . --format table
```

> "I ran it on our monorepo and had a full inventory of every classical primitive in 40 seconds. The baseline diffing is exactly what we needed to not break the build while we migrate." — *Senior Backend Engineer, FinTech*

---

## Section 2 — For security leaders (economic buyer)

### Your board is asking about post-quantum readiness. Your auditor will ask for evidence. You have neither.

Most organizations cannot answer three questions today:
1. **Where** is classical cryptography used across our codebase?
2. **How much** of it is first-party vs. transitive dependency?
3. **What is our remediation timeline**, and how do we prove progress to auditors?

pqc-guard turns "we think we're fine" into a signed, timestamped, auditable record.

**Enterprise capabilities:**

- **Org-wide CBOM aggregation.** One dashboard across hundreds of repositories, with burn-down charts and per-repo drill-down.
- **Compliance export.** One-click packages formatted for NIST, FedRAMP, DORA, and NIS2 auditors — including cryptographic proof of remediation timelines.
- **Runtime & container scanning.** Go beyond source code: scan compiled containers, TLS endpoints, and lockfiles (Cargo.lock, go.mod, requirements.txt) for transitive weak crypto.
- **Air-gapped & self-hosted.** Runs entirely inside your VPC. Zero external telemetry. Mandatory for defense and banking.
- **SSO/SAML, RBAC, dedicated SLA.** Enterprise access controls and custom Tree-sitter rule authoring support.
- **Anchored pricing.** A single Big Four cryptographic readiness audit costs €50k–€150k. An annual Enterprise license starts at €35k — and it's continuous, not a point-in-time snapshot.

**CTA:** Book a 20-minute compliance walkthrough with our team.

---

## Section 3 — How it works

1. **Scan.** `pqc-guard scan .` walks your tree, parses Go/Python/Rust with Tree-sitter, and emits findings with file, line, primitive, and NIST replacement.
2. **Baseline.** `pqc-guard scan . --format json -o baseline.json` captures the current state. Commit it.
3. **Gate.** `pqc-guard ci . --baseline baseline.json` fails only on *new* findings. Legacy debt stays visible but doesn't block PRs.
4. **Report.** Export CycloneDX 1.6 CBOM or SARIF 2.1 for your SIEM, audit trail, or compliance tooling.
5. **Remediate.** Use the MCP server in your IDE for inline FIPS 203/204 migration playbooks, or let the Enterprise PR bot open tested migration PRs automatically.

---

## Section 4 — Feature comparison

| Capability | Community (Free) | Team ($49/dev/mo) | Enterprise (Custom) |
|---|---|---|---|
| Local AST scanner (Go/Python/Rust) | ✅ | ✅ | ✅ |
| CycloneDX CBOM / SARIF export | ✅ | ✅ | ✅ |
| Single-repo CI gate + baseline diffing | ✅ | ✅ | ✅ |
| IDE MCP server (FIPS playbooks) | ✅ | ✅ | ✅ |
| Multi-repo dashboard (up to 25 repos) | — | ✅ | ✅ |
| Automated PR remediation bot | — | ✅ | ✅ |
| Private rule & playbook registry | — | ✅ | ✅ |
| Org-wide dashboard + burn-down charts | — | — | ✅ |
| Runtime / container / binary scanning | — | — | ✅ |
| Transitive dependency analysis | — | — | ✅ |
| Compliance export (NIST/FedRAMP/DORA/NIS2) | — | — | ✅ |
| Air-gapped / self-hosted | — | — | ✅ |
| SSO/SAML, RBAC, dedicated SLA | — | — | ✅ |

---

## Section 5 — FAQ

**Q: Does pqc-guard send my code anywhere?**
No. All scanning is local. The open-source CLI makes zero network calls. Enterprise deployments are fully air-gapped.

**Q: What languages are supported?**
Go, Python, and Rust today (plus X.509 certificate files). Java and C++ are on the roadmap.

**Q: How is this different from Semgrep or CodeQL?**
Semgrep and CodeQL are general-purpose. pqc-guard is purpose-built for post-quantum migration: every finding maps to a specific NIST FIPS 203/204/205 replacement, and the baseline-diffing model is designed for incremental migration across hundreds of repos without breaking CI.

**Q: Can I run this in CI without a license?**
Yes. The Community Edition is free forever and includes single-repo CI gating. No sign-up required.

---

## Footer

**pqc-guard** — Post-quantum crypto, found and fixed.
GitHub · Docs · Discord · Book a demo

Apache 2.0 / MIT licensed. © 2026.
EOF
echo done
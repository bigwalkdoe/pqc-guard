# pqc-guard — Production Readiness Checklist & Go-To-Market

## 1. Technical Readiness

### Code & Tests
- [x] `cargo fmt --check` clean
- [x] `cargo clippy --all-targets -- -D warnings` clean
- [x] `cargo test` green (all suites)
- [x] `cargo test --features dashboard` green
- [x] actionlint clean on all workflow files
- [x] Composite GitHub Action runs `--locked` build + release binary fallback
- [x] Baseline gate (`ci --baseline`) reports `New: 0` on own repo

### Security & Privacy
- [x] No network calls in scanner; scanning is local and deterministic
- [x] No telemetry; dashboard is opt-in and self-hosted
- [x] Air-gapped deployment supported (dashboard runs in VPC)
- [x] Bearer token auth + token-file + rate limiting on dashboard
- [x] Audit log of ingests

### Packaging & Distribution
- [x] Tag-triggered release workflow (Linux x86_64 + aarch64)
- [x] Tarball + SHA256 per target
- [x] SBOM (SPDX-JSON) per target
- [x] SLSA build provenance attestation
- [x] Homebrew formula template
- [ ] Crates.io publish (when ready)
- [ ] Container image (Docker) — deferred per user request

### Compliance Artifacts
- [x] CycloneDX 1.6 CBOM export
- [x] SARIF 2.1 export
- [x] FIPS 203/204/205 replacement guidance per finding

## 2. Go-To-Market (Open-Core)

### Positioning
- **Community (Free):** local CLI, single-repo MCP, basic CBOM, single-repo CI gate.
- **Team ($49/dev/mo):** CI PR gate + baseline diffing, PR remediation bot, private rule registry, team dashboard (≤25 repos).
- **Enterprise ($25k–$75k+/yr):** org-wide CBOM/audit export (NIST/FedRAMP/DORA/NIS2), runtime/container/binary scanning, air-gapped, SSO/SAML/RBAC.

### Launch Channels
1. **GitHub** — README, topics, description already set; default branch `main`.
2. **Hacker News / Reddit** — "Show HN: pqc-guard" with the 30-second scan demo.
3. **Dev communities** — Rust/Go/Python Discord, DevSecOps Slack groups.
4. **Security conferences** — RSA, Black Hat, DEF CON (post-quantum track).
5. **Content** — blog posts on "migrating to ML-KEM in Go/Python/Rust".

### First 10 Customers (outreach targets)
- FinTech with SOC 2 / PCI-DSS exposure
- HealthTech under HIPAA + emerging PQC mandates
- Defense contractors with CMMC requirements
- European enterprises under DORA/NIS2
- Crypto exchanges with HSM roadmaps

### Sales Motion
- **Bottom-up:** free CLI → developer adoption → internal security team notices.
- **Top-down:** CISO outreach anchored against €50k–€150k Big Four audit costs.
- **Proof:** case study showing "X findings → 0 new findings in 90 days".

## 3. Pricing Rules (from strategy)
- Never charge per scan or per line of code.
- Keep MCP server free (viral internal marketing).
- Charge per contributing developer or repo tier.
- Anchor Enterprise against audit/consulting costs.

## 4. Immediate Next Actions (to close first deal)
1. Publish v0.1.0 tag to trigger release pipeline.
2. Record a 2-minute demo video (scan → baseline → CI gate → CBOM).
3. Set up a Calendly for "20-minute compliance walkthrough".
4. Add a `pqc-guard` GitHub Action to the Marketplace (when ready).
5. Reach out to 5 target FinTech CISOs with the landing page.

## 5. Metrics to Track
- GitHub stars / forks / clones
- `cargo install pqc-guard` downloads (crates.io)
- Action usage (GitHub Marketplace installs)
- Dashboard ingests per org
- Conversion: free → Team → Enterprise
- Time-to-first-scan (target: < 60 seconds)
EOF
echo done
# Show HN: pqc-guard — find quantum-vulnerable crypto in your codebase

**Title:** Show HN: pqc-guard – find quantum-vulnerable crypto in Go/Python/Rust/Java/C++

**Body:**

Hi HN,

I built pqc-guard, a deterministic scanner that finds quantum-vulnerable cryptography (RSA, ECC, DH, SHA-1) in source code and maps each finding to its NIST FIPS 203/204 replacement. It's written in Rust, uses Tree-sitter for AST-accurate detection, and ships as a single binary with zero network calls.

**Why I built it:** NIST deprecated RSA and ECDSA. Regulators under DORA, NIS2, and NIST are demanding Cryptographic Bills of Materials and post-quantum transition plans. But most teams can't answer "where is classical crypto used across our codebase?" Existing regex scanners drown you in false positives from comments and strings. Unconstrained AI agents hallucinate broken crypto when asked to migrate.

**What it does:**
- Scans Go, Python, Rust, Java, and C++ source trees in milliseconds
- AST-accurate detection (Tree-sitter) — no false positives from comments
- Emits CycloneDX 1.6 CBOM and SARIF 2.1.0
- Baseline diffing: `pqc-guard ci --baseline` blocks new RSA/ECC without breaking on legacy debt
- MCP server (`pqc-guard mcp`) serves FIPS 203/204 migration recipes to Cursor, Claude Code, Windsurf
- Also scans X.509 certs, dependency lockfiles (Cargo.lock, go.mod, requirements.txt), ELF/Mach-O/PE binaries, and live TLS endpoints

**Quick start:**
```
cargo install pqc-guard
pqc-guard scan . --format table
```

**GitHub Action (composite, builds from source):**
```yaml
- uses: bigwalkdoe/pqc-guard@v0.5.0
  with:
    path: .
    baseline: .github/pqc-baseline.json
```

**Landing page:** https://bigwalkdoe.github.io/pqc-guard/
**Dashboard (live):** https://pqc-guard.fly.dev
**Repo:** https://github.com/bigwalkdoe/pqc-guard
**Release:** https://github.com/bigwalkdoe/pqc-guard/releases/tag/v0.5.0

Open source (Apache 2.0 / MIT). No telemetry, no network calls, no sign-up. I'd love feedback on the rule coverage and the MCP recipes — especially if you've done a PQC migration and have war stories.

Happy to answer questions about the Tree-sitter queries, the baseline diffing approach, or the MCP playbook format.
<div align="center">

# `pqc-guard`

**Deterministic scanner for quantum-vulnerable cryptography and secrets in Go, Python, Rust, Java, and C++.**

[![License](https://img.shields.io/badge/License-Proprietary-blue.svg)](#license)
[![Version](https://img.shields.io/badge/version-0.7.0-0ea5e9?style=flat-square)](Cargo.toml)

[Quickstart](#quickstart) • [MCP Setup](#mcp-server-setup) • [Usage](#usage) • [Development](#development)

</div>

---

## Why pqc-guard?

NIST deprecated RSA, ECDSA, and DH. The migration to ML-KEM and ML-DSA is inevitable. The only question is whether you find the call sites now or during a fire drill. pqc-guard parses Go, Python, Rust, Java, and C++ with tree-sitter, reports the algorithms Shor's algorithm breaks, detects leaked secrets (AWS keys, GitHub tokens, private keys), emits CycloneDX 1.6 CBOM and SARIF 2.1.0, and serves FIPS 203/204 migration recipes to AI agents over MCP.

- **AST-accurate, not regex.** Tree-sitter queries catch real call sites, not comments or strings.
- **Line-precise findings.** File, line range, exact snippet, and the NIST replacement primitive.
- **Drop-in CI gate.** `pqc-guard ci --baseline` blocks new RSA/ECC without breaking the build on legacy debt.
- **IDE MCP server.** `pqc-guard mcp` inside Cursor/Claude Code/Windsurf for inline FIPS playbooks.
- **Secret scanning.** Gitleaks-style detection of AWS keys, GitHub tokens, private keys, JWTs, and hardcoded passwords.
- **Free to evaluate.** Proprietary license; commercial use requires a key. No sign-up, no API key, no telemetry.

---

## Quickstart

### Prerequisites
- Rust toolchain (stable)
- For release binaries: Linux `x86_64` or `aarch64`

### Install
```bash
cargo install --path .
```

Prebuilt binaries are published on the [Releases page](https://github.com/bigwalkdoe/pqc-guard/releases) for Linux `x86_64` and `aarch64`:

```bash
curl -LO https://github.com/bigwalkdoe/pqc-guard/releases/latest/download/pqc-guard-x86_64-unknown-linux-gnu.tar.gz
curl -LO https://github.com/bigwalkdoe/pqc-guard/releases/latest/download/pqc-guard-x86_64-unknown-linux-gnu.tar.gz.sha256
sha256sum -c pqc-guard-x86_64-unknown-linux-gnu.tar.gz.sha256
tar -xzf pqc-guard-x86_64-unknown-linux-gnu.tar.gz
install pqc-guard /usr/local/bin/
```

### Build from source
```bash
git clone https://github.com/bigwalkdoe/pqc-guard.git
cd pqc-guard
cargo build --release
```

The scanner has no runtime services. Local scan modes make no network calls; `scan-tls` connects to the target endpoint you specify.

---

## MCP Server Setup

Communicates over stdio (JSON-RPC). Example client config:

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

### Exposed MCP Tools

| Tool | Purpose | Key Arguments |
| :--- | :--- | :--- |
| `scan_codebase` | Scans a directory and returns the JSON report | `path`, `severity` (optional) |
| `get_pqc_remediation_recipe` | Returns a language-specific migration recipe with code | `language` (`go`/`python`/`rust`/`java`/`cpp`), `primitive`, `mode` (`hybrid`/`pure`) |

The recipes are embedded from `playbooks/fips_203_mlkem.md` and `playbooks/fips_204_mldsa.md`.

### MCP Registry Listings

- **Smithery:** configuration file `smithery.yaml` is included; listings are not currently claimed.
- **Docker:** build locally from `Dockerfile.mcp` (`docker build -f Dockerfile.mcp .`).
- **Manual:** install binary + add to your MCP client config (see above)


---

## Usage

```bash
# Human-readable table (default)
pqc-guard scan .

# Machine-readable JSON
pqc-guard scan . --format json

# CycloneDX 1.6 CBOM
pqc-guard scan . --format cyclonedx --output cbom.json

# SARIF 2.1.0 for code scanning
pqc-guard scan . --format sarif --output pqc-guard.sarif

# CI gate (fail only on new findings)
pqc-guard ci . --baseline .github/pqc-baseline.json

# Aggregate many container images under one shared budget (deduplicates shared layers, merged CycloneDX SBOM with provenance)
pqc-guard aggregate ./images --format table

# Probe a live TLS endpoint
pqc-guard scan-tls example.com:443 --format json

# Suppress a reviewed occurrence (fingerprint-scoped, auditable)
# File format (v1): {"version":1,"suppressions":[{"fingerprint":"<sha256>","rule_id":"...","reason":"..."}]}
pqc-guard scan . --suppress .pqc-guard-suppress.json

# Secret scanning (automatic during scan)
pqc-guard scan . --format table  # includes secret findings
```

Additional scanning (automatic during `scan`): X.509 certificates (PEM/DER), dependency lockfiles (`Cargo.lock`, `go.mod`, `requirements.txt`), ELF/Mach-O/PE binaries.

### Baselines

```bash
pqc-guard scan . --format json --output pqc-baseline.json
pqc-guard verify . --baseline pqc-baseline.json
pqc-guard ci . --baseline pqc-baseline.json
```

### GitHub Action

```yaml
- uses: bigwalkdoe/pqc-guard@2b1677b148de4f01318e6be732592a6dbb2494c2 # v0.7.0
  with:
    path: .
    baseline: .github/pqc-baseline.json
```

### GitLab CI

**Option 1: Component (recommended)**
```yaml
include:
  - component: $CI_SERVER_FQDN/bigwalkdoe/pqc-guard/.gitlab/ci/components/pqc-guard@v0.7.0

pqc-guard:
  stage: test
  inputs:
    baseline: "pqc-baseline.json"
    fail-on: "critical"
```

**Option 2: Standalone template**
Copy `.gitlab-ci.yml.template` from this repo to your project as `.gitlab-ci.yml`, or include the variables and job in your existing pipeline. Configure via CI/CD variables:
- `PQC_GUARD_VERSION` — release tag (e.g. `v0.7.0`) or `latest`
- `PQC_GUARD_BASELINE` — path to baseline JSON (optional)
- `PQC_GUARD_FAIL_ON` — `never`, `critical`, or `any`
- `PQC_GUARD_MIN_SEVERITY` — `all` or `critical`

The job uploads SARIF to GitLab's SAST report (Security Dashboard) and as a job artifact.

### Dashboard (optional)

```bash
cargo build --release --features dashboard
./target/release/pqc-guard-dashboard --bind 0.0.0.0:8080 --db ./pqc-guard.db
pqc-guard dashboard ingest --url http://localhost:8080 --repo my-repo --commit $(git rev-parse HEAD) .
```

Features: token-scoped org isolation, drift tracking, trend charts, optional webhook alerts, OIDC SSO (experimental), Paystack and Stripe billing, tier enforcement.

---

## Development

### Running tests
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --features dashboard
```

### Building
```bash
cargo build --release
cargo build --release --features dashboard
```

### Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Links

- **Landing page:** https://bigwalkdoe.github.io/pqc-guard/
- **Dashboard:** https://pqc-guard.fly.dev
- **GitHub:** https://github.com/bigwalkdoe/pqc-guard
- **Releases:** https://github.com/bigwalkdoe/pqc-guard/releases

## License

Proprietary. Copyright (c) 2026 bigwalkdoe. All rights reserved.
No use, copy, modify, distribute, or sublicense rights are granted except
under a commercial license agreement. Commercial licenses:
https://arcvanti-devtools.fly.dev/catalog/

## Commercial License

Evaluate locally. For supported/production use, get a commercial license at [Arcvanti Devtools](https://arcvanti-devtools.fly.dev/catalog/) — or get the [Bundle](https://arcvanti-devtools.fly.dev/catalog/) for all tools.

# GitLab CI integration - trigger CI

<div align="center">

# `pqc-guard`

**Deterministic scanner for quantum-vulnerable cryptography and secrets in Go, Python, Rust, Java, and C++.**

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Version](https://img.shields.io/badge/version-0.6.0-0ea5e9?style=flat-square)](Cargo.toml)

[Quickstart](#quickstart) • [MCP Setup](#mcp-server-setup) • [Usage](#usage) • [Development](#development)

</div>

---

## Why pqc-guard?

NIST deprecated RSA, ECDSA, and DH. Your auditor will ask. The migration to ML-KEM and ML-DSA is inevitable — the only question is whether you find the call sites now or during a fire drill. pqc-guard parses Go, Python, Rust, Java, and C++ with tree-sitter, reports the algorithms Shor's algorithm breaks, detects leaked secrets (AWS keys, GitHub tokens, private keys), emits CycloneDX 1.6 CBOM and SARIF 2.1.0, and serves FIPS 203/204 migration recipes to AI agents over MCP.

- **AST-accurate, not regex.** Tree-sitter queries catch real call sites, not comments or strings.
- **Line-precise findings.** File, line range, exact snippet, and the NIST replacement primitive.
- **Drop-in CI gate.** `pqc-guard ci --baseline` blocks new RSA/ECC without breaking the build on legacy debt.
- **IDE MCP server.** `pqc-guard mcp` inside Cursor/Claude Code/Windsurf for inline FIPS playbooks.
- **Secret scanning.** Gitleaks-style detection of AWS keys, GitHub tokens, private keys, JWTs, and hardcoded passwords.
- **Free forever.** Apache 2.0 / MIT. No sign-up, no API key, no telemetry.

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

The binary has no runtime services and no network calls. Scanning is local and repeatable.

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

- **Smithery:** `smithery install pqc-guard` (config: `smithery.yaml`)
- **Docker:** `docker run --rm -i pqc-guard-mcp` (image built from `Dockerfile.mcp`)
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

# Probe a live TLS endpoint
pqc-guard scan-tls example.com:443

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
- uses: bigwalkdoe/pqc-guard@main
  with:
    path: .
    baseline: .github/pqc-baseline.json
```

### Dashboard (optional)

```bash
cargo build --release --features dashboard
./target/release/pqc-guard-dashboard --bind 0.0.0.0:8080 --db ./pqc-guard.db
pqc-guard dashboard ingest --url http://localhost:8080 --repo my-repo --commit $(git rev-parse HEAD) .
```

Features: multi-tenant org scoping, drift tracking, trend charts, webhook alerts, SSO/SAML scaffolding, Stripe + Paystack billing, tier enforcement.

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
See [CONTRIBUTING.md](CONTRIBUTING.md). Design specs and plans live in `docs/superpowers/specs/` and `docs/superpowers/plans/`.

## Links

- **Landing page:** https://bigwalkdoe.github.io/pqc-guard/
- **Dashboard:** https://pqc-guard.fly.dev
- **GitHub:** https://github.com/bigwalkdoe/pqc-guard
- **Releases:** https://github.com/bigwalkdoe/pqc-guard/releases

## License

MIT OR Apache-2.0 (see [LICENSE-MIT](LICENSE-MIT))
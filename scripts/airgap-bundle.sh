#!/bin/bash
set -euo pipefail

# Build an air-gapped bundle of pqc-guard.
# Run on a machine WITH internet access, then transfer the bundle to the air-gapped env.

OUTDIR="${1:-./pqc-guard-airgap}"
mkdir -p "$OUTDIR"

echo "=== Vendoring Rust dependencies ==="
cargo vendor --locked > /dev/null 2>&1 || cargo vendor
cp -r vendor "$OUTDIR/" 2>/dev/null || true

echo "=== Building release binary ==="
cargo build --release --features dashboard
cp target/release/pqc-guard "$OUTDIR/"
cp target/release/pqc-guard-dashboard "$OUTDIR/" 2>/dev/null || true

echo "=== Copying config files ==="
cp Cargo.toml Cargo.lock "$OUTDIR/"
cp -r rules "$OUTDIR/"
cp -r playbooks "$OUTDIR/"
cp -r .github/pqc-baseline.json "$OUTDIR/" 2>/dev/null || true

echo "=== Creating .cargo/config.toml for offline builds ==="
mkdir -p "$OUTDIR/.cargo"
cat > "$OUTDIR/.cargo/config.toml" <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

echo "=== Creating install script ==="
cat > "$OUTDIR/install.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "Installing pqc-guard from $DIR"
cp "$DIR/pqc-guard" /usr/local/bin/
chmod +x /usr/local/bin/pqc-guard
if [ -f "$DIR/pqc-guard-dashboard" ]; then
    cp "$DIR/pqc-guard-dashboard" /usr/local/bin/
    chmod +x /usr/local/bin/pqc-guard-dashboard
fi
echo "Done. Run: pqc-guard --version"
EOF
chmod +x "$OUTDIR/install.sh"

echo "=== Creating README ==="
cat > "$OUTDIR/README.txt" <<'EOF'
pqc-guard Air-Gapped Bundle
===========================

This bundle contains everything needed to run pqc-guard without internet access.

Contents:
  pqc-guard              - CLI scanner binary
  pqc-guard-dashboard    - Dashboard binary (optional)
  vendor/                - Vendored Rust crate dependencies
  rules/                 - Tree-sitter detection rules
  playbooks/             - FIPS 203/204 migration recipes
  .cargo/config.toml     - Offline cargo configuration
  install.sh             - Install script

Installation:
  ./install.sh

Offline rebuild (if needed):
  cargo build --release --offline --features dashboard

Verification:
  pqc-guard --version
  pqc-guard scan . --format table
EOF

echo "=== Bundle complete: $OUTDIR ==="
du -sh "$OUTDIR"

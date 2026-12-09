# pqc-guard — release pipeline design

Date: 2026-12-09
Status: proposed
Scope: add a tag-triggered release workflow that builds, tests, packages, and publishes release assets for Linux x86_64 and aarch64. No changes to the scanner, CBOM, SARIF, MCP, or baseline contracts; the composite action keeps building from source.

## 1. Intent

Today there are no release artifacts: consumers must install Rust and build. A release pipeline publishes versioned, checksummed binaries so users (and later the action) can download instead of compiling.

## 2. Goals

- Trigger on push of a `v*` tag.
- Run the full test gate before building.
- Build release binaries for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` with `--locked`.
- Publish a GitHub Release with one tarball + SHA256 per target.
- Document installation from a release in README.

## 3. Non-goals

- macOS/Windows binaries (future).
- Switching the composite action to download releases (future; keeps building from source).
- Code signing, SBOMs, or attestations.
- Automated version bumping or changelog generation.

## 4. Workflow

File: `.github/workflows/release.yml`

- `on.push.tags: ['v*']`, `permissions: contents: write`.
- `test` job: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` on `ubuntu-latest`.
- `build` job (needs test): matrix of two targets on native runners, builds with `cargo build --release --locked --target`, packages `pqc-guard-<target>.tar.gz` plus `.sha256`, uploads as artifacts.
- `release` job (needs build): downloads all artifacts, creates the release with `gh release create ${{ github.ref_name }}` and attaches every file, using `GITHUB_TOKEN`.

## 5. Release asset naming

- `pqc-guard-x86_64-unknown-linux-gnu.tar.gz` (+ `.sha256`)
- `pqc-guard-aarch64-unknown-linux-gnu.tar.gz` (+ `.sha256`)

Each tarball contains a single `pqc-guard` binary.

## 6. Testing and validation

- actionlint on the new workflow; YAML structural checks.
- Workflow is only proven on GitHub after a tag push; local validation covers syntax and command simulation.

## 7. Done when

- Workflow file present and validated.
- README documents installing from a release and verifying the checksum.
- Committed and pushed.

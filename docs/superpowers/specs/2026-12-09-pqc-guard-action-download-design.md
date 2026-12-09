# pqc-guard — action release-download design

Date: 2026-12-09
Status: proposed
Scope: make the composite action prefer a prebuilt release binary, falling back to building from source. Keeps the action working on pull requests (no release exists yet) and speeds up consumer runs.

## 1. Intent

The action currently always compiles from source (~3-4 min). Releases now exist (Linux x86_64/aarch64). Downloading the matching tarball cuts consumer CI time, while the build fallback keeps PR/dogfood runs working.

## 2. Goals

- Add a `version` input (default `latest`).
- Detect the runner architecture and map it to a release target triple.
- Try to download + verify (SHA256) + extract the matching release tarball.
- On any failure (unsupported arch, missing release, checksum mismatch, network error), build from source with `--locked`.
- Expose the resulting binary path to subsequent steps via `PQC_GUARD_BIN`.
- Keep all existing inputs/outputs and gate semantics.

## 3. Non-goals

- macOS/Windows support (action remains Linux-only).
- Code signing/attestation verification.
- Removing the build fallback.
- Changing the release workflow.

## 4. Behavior

Install step (bash):

1. `arch=$(uname -m)`; map `x86_64`→`x86_64-unknown-linux-gnu`, `aarch64`→`aarch64-unknown-linux-gnu`; else build.
2. Resolve download base: if `version == latest`, use `.../releases/latest/download/...`; else `.../releases/download/${version}/...`.
3. Download tarball + `.sha256`; verify with `sha256sum -c`; extract to `$GITHUB_ACTION_PATH/dist`; set `PQC_GUARD_BIN`.
4. On failure, run `cargo build --release --locked --manifest-path ...` and set `PQC_GUARD_BIN` to the built binary.
5. Write `PQC_GUARD_BIN` to `$GITHUB_ENV` and echo it to `$GITHUB_OUTPUT` as `bin`.

Rust toolchain + cache steps remain (needed for the fallback). The scan/gate steps use `$PQC_GUARD_BIN` instead of the hardcoded target path.

## 5. Testing and validation

- actionlint + PyYAML structural checks.
- Local simulation: force the build path (no network/release) and confirm scan+gate still work; simulate a download by pointing at a local file (optional).
- Full Rust gates unchanged.

## 6. Done when

- `version` input added and documented.
- Install step downloads-or-builds and sets `PQC_GUARD_BIN`.
- Scan/gate steps use `PQC_GUARD_BIN`.
- README documents `version` and the download behavior.
- Validated and pushed.

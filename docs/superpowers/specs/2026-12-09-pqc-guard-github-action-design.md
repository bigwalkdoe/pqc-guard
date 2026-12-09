# pqc-guard — GitHub Action design

Date: 2026-12-09
Status: approved for implementation
Scope: package the existing CLI as a composite GitHub Action, add a dogfood workflow with a committed baseline, and document usage. No Rust API changes, no new dependencies, and no changes to the scan, verify, ci, CBOM, SARIF, or MCP contracts.

## 1. Intent

The scanner is usable in CI today, but each consumer must install Rust, build the binary, generate SARIF, upload artifacts, and wire the baseline gate by hand. This increment ships one step that does all of it:

```yaml
- uses: bigwalkdoe/pqc-guard@feat/weeks-1-2
  with:
    path: .
    baseline: .github/pqc-baseline.json
```

The target is the private `bigwalkdoe/pqc-guard` repository and other private repositories in the same account. There is no release pipeline yet, so the action builds the scanner from its own checkout. The repository also dogfoods the action on every push and pull request.

## 2. Goals

- A composite action at the repository root that builds `pqc-guard` from source with `--locked` and runs it.
- Inputs for `path`, `baseline`, `fail-on`, `min-severity`, SARIF file location, artifact upload, and code-scanning upload.
- Always generate a SARIF file; upload it as a workflow artifact by default; upload to code scanning only when requested.
- Preserve the CLI's gate semantics: with a baseline, fail only on new fingerprints (`ci`); without one, apply `scan --fail-on`.
- Run report generation and uploads before the gate, so a failing gate still leaves the SARIF result for triage.
- Dogfood the action from the same commit with a committed baseline.
- Document inputs, outputs, permissions, and the private-repository code-scanning caveat.

## 3. Non-goals

- Release binaries, GitHub Releases, crates.io publishing, Docker images, marketplace listing, or tags. The action is consumed by ref (branch or SHA) for now.
- Windows support. The action targets `ubuntu-latest`; macOS is expected to work but is unverified.
- Automatic baseline updates or inline suppression comments.
- New CLI flags or commands. In particular, `ci` keeps its current contract and does not gain `--min-severity`.
- PR comments, annotations outside SARIF code scanning, or a dashboard.
- Presigning or attesting the built binary.

## 4. Why a composite action

**A. Composite action vs. Docker action vs. JavaScript action — chose composite.**
The deliverable is a Rust binary; a composite action can install the toolchain, build, and invoke it without an image registry or a JS wrapper. Docker would add an image build/publish step before the action is usable. A JavaScript action would still need to shell out to Cargo and would add a Node dependency.

**B. Build from source vs. download a release binary — chose build from source.**
There is no release artifact yet, and the repository is private. `Swatinem/rust-cache@v2` keeps the cost acceptable after the first run. `--locked` plus the committed `Cargo.lock` makes builds reproducible enough for a private tool. Revisit this when a release pipeline exists.

**C. Reuse `ci`/`scan` for the gate vs. parse SARIF in the action — chose reuse.**
The fingerprint comparison logic already lives in `src/baseline.rs` and is covered by tests. Reimplementing it in shell would create a second, drift-prone contract and would not handle duplicate fingerprints. The cost is a second scan when a baseline is used; scans are local and fast relative to the build.

## 5. Action contract

File: `action.yml` at the repository root.

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan, relative to the workspace. |
| `baseline` | `""` | Path to a JSON report from `pqc-guard scan --format json`. When set, the gate fails only on fingerprints absent from the baseline. |
| `fail-on` | `critical` | No-baseline gate threshold: `never`, `critical`, or `any`. Ignored when `baseline` is set. |
| `min-severity` | `all` | Minimum severity in the SARIF report and the no-baseline gate: `all` or `critical`. |
| `sarif-file` | `pqc-guard.sarif` | Output path for the SARIF file. Parent directories are created. |
| `upload-artifact` | `true` | Upload the SARIF file as a workflow artifact. |
| `upload-sarif` | `false` | Upload the SARIF file to GitHub code scanning. Requires `security-events: write`. |
| `artifact-name` | `pqc-guard-sarif` | Name of the uploaded artifact. |

### Outputs

| Output | Description |
| --- | --- |
| `sarif-file` | Path of the generated SARIF file, resolved from the workspace. |

Boolean inputs are strings; compare against `'true'`.

### Steps

1. Install the stable Rust toolchain with `dtolnay/rust-toolchain@stable`.
2. Restore the Cargo cache with `Swatinem/rust-cache@v2`, scoped to `github.action_path` so the action's own `target/` is cached rather than the consumer's.
3. Build with `cargo build --release --locked --manifest-path "$GITHUB_ACTION_PATH/Cargo.toml"`.
4. Create the SARIF parent directory and run `pqc-guard scan <path> --format sarif --min-severity <min-severity> --output <sarif-file>` with no `--fail-on`.
5. If `upload-artifact` is `true`, upload the SARIF file as `artifact-name` with `if-no-files-found: error`.
6. If `upload-sarif` is `true`, upload through `github/codeql-action/upload-sarif@v4`.
7. Enforce the gate:
   - `baseline` non-empty: `pqc-guard ci <path> --baseline <baseline>`.
   - Otherwise: `pqc-guard scan <path> --min-severity <min-severity> --fail-on <fail-on>`.
8. The action's exit status is the gate's exit status. Build, I/O, and scan errors exit non-zero as they do in the CLI.

All `run` steps use `shell: bash` and receive inputs through `env:` variables rather than direct `${{ inputs.* }}` interpolation, so values such as a path containing shell metacharacters are not executed.

### Gate semantics

| Baseline | Gate command | Fails when |
| --- | --- | --- |
| empty | `scan --fail-on` | the report reaches the `fail-on` threshold |
| set | `ci --baseline` | the scan contains a fingerprint outside the baseline |

`min-severity` filters the SARIF report and the no-baseline gate. In baseline mode the gate compares the full scan, because `ci` has no severity filter; a baseline created with `--min-severity critical` omits moderate findings, so those appear as new. This is documented rather than changing the CLI contract.

The baseline must be generated from the same root as `path`; fingerprints contain the scan-relative path. The default root is the repository root.

## 6. Dogfood workflow

File: `.github/workflows/pqc-guard.yml`.

- Triggers on every `push` and `pull_request`.
- `permissions: contents: read` at the workflow level; no code-scanning permission because `upload-sarif` stays `false` for this private repository.
- Checks out the repository, then runs `uses: ./` with `path: .`, `baseline: .github/pqc-baseline.json`, and the default artifact upload.
- `uses: ./` exercises the action from the checked-out commit, so a pull request that breaks `action.yml` fails the dogfood job.

The committed baseline `.github/pqc-baseline.json` is produced with:

```bash
cargo build --release --locked
target/release/pqc-guard scan . --format json --output .github/pqc-baseline.json
```

It captures the intentionally vulnerable fixture files under `tests/fixtures/`. Adding a new vulnerable fixture fails `ci` until the baseline is refreshed, which is the desired behavior for the scanner's own repository. `target/` and other ignored directories are excluded by the scanner's standard filters.

## 7. Permissions

- `contents: read` — required by `actions/checkout`.
- `security-events: write` — only when `upload-sarif: true`. Code scanning on private repositories requires GitHub Advanced Security to be enabled; the action defaults to artifact upload because `bigwalkdoe/pqc-guard` does not have it.
- No `pull-requests: write`, `issues: write`, or `actions: write` is needed.

## 8. Third-party action refs

- `actions/checkout@v7` (consumer workflow)
- `actions/upload-artifact@v7`
- `github/codeql-action/upload-sarif@v4`
- `dtolnay/rust-toolchain@stable`
- `Swatinem/rust-cache@v2`

Major-tag refs keep the internal action simple. README recommends pinning `bigwalkdoe/pqc-guard` itself to a commit SHA once a stable ref exists.

## 9. Testing and validation

- `actionlint` on `.github/workflows/pqc-guard.yml` once installed; PyYAML structural checks on both YAML files (with an `on`-safe loader).
- Assert composite requirements: `runs.using: composite`, every `run` step has `shell`, every output has `value`, and every declared input is used.
- Local simulation of the action's commands: release build, SARIF generation into a nested directory, artifact payload present, `ci` against the committed baseline exits `0`, and a temporary new finding makes it exit `1`.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` remain green (no Rust source changes expected).
- The dogfood workflow itself is only proven on GitHub after pushing; the design records that limitation.

## 10. Done when

- `action.yml` implements the contract in §5 and the dogfood workflow runs the local action with the committed baseline.
- README documents the action, input/output tables, permissions, baseline expectations, and the code-scanning caveat.
- Validation in §9 passes and the increment is committed on `feat/github-action`, then merged into `feat/weeks-1-2` and pushed.

# GitHub Action Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a composite GitHub Action that builds `pqc-guard` from source, emits SARIF, uploads it as an artifact, gates on a baseline, and dogfoods itself from this repository.

**Architecture:** `action.yml` at the repository root installs Rust, caches the action's Cargo build, builds the release binary with `--locked`, generates SARIF, uploads the artifact and optional code-scanning result, then runs `ci --baseline` or `scan --fail-on` as the final gate. `.github/workflows/pqc-guard.yml` runs the local action on push and pull requests against a committed `.github/pqc-baseline.json`. No Rust source changes.

**Tech Stack:** GitHub composite actions, `dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`, `actions/upload-artifact@v7`, `github/codeql-action/upload-sarif@v4`, the existing `pqc-guard` CLI.

**Spec:** `docs/superpowers/specs/2026-12-09-pqc-guard-github-action-design.md`

## Global Constraints

- No changes to Rust source, dependencies, or the scan/verify/ci/CBOM/SARIF/MCP contracts.
- Composite action: `runs.using: composite`, and every `run` step has `shell: bash`.
- Every declared input must be used; every output has a `value`.
- Never interpolate `${{ inputs.* }}` directly inside `run:` scripts; pass values through `env:`.
- Generate and upload reports before the gate so a failing gate still leaves the SARIF file.
- Boolean inputs are strings; compare against `'true'`.
- Gate semantics: non-empty `baseline` → `ci --baseline`; otherwise `scan --fail-on`.
- `min-severity` filters the SARIF report and the no-baseline gate; `ci` is unchanged and always compares the full scan.
- Target runner is `ubuntu-latest`; no Windows support.
- No release binaries, tags, Docker, or marketplace publishing in this increment.

## Review Focus

- Composite action validity: `using: composite`, `shell` on every `run`, `value` on every output, declared inputs all consumed.
- Gate ordering: artifact and code-scanning uploads happen before the gate, and the SARIF step never gets `--fail-on`.
- Input safety: no `${{ inputs.* }}` inside a `run:` script.
- Baseline consistency: workflow scans `.` and the committed baseline was generated from `.`; the gate passes locally.
- Private-repo default: `upload-sarif` is `false`; README states the `security-events: write` requirement and GHAS caveat.
- Dogfood uses `uses: ./`, so pull requests exercise the modified action.

---

### Task 1: Composite action

**Files:**
- Create: `action.yml`

**Interfaces:**
- Consumes: the existing CLI (`scan`, `ci`) and `Cargo.lock`.
- Produces:
  - Inputs: `path`, `baseline`, `fail-on`, `min-severity`, `sarif-file`, `upload-artifact`, `upload-sarif`, `artifact-name`.
  - Output: `sarif-file` (`${{ steps.scan.outputs.sarif-file }}`).

- [ ] **Step 1: Write `action.yml`**

```yaml
name: pqc-guard
description: Scan for quantum-vulnerable cryptography, emit SARIF, and fail on new findings.
author: bigwalkdoe

branding:
  icon: shield
  color: purple

inputs:
  path:
    description: Directory to scan, relative to the workspace.
    required: false
    default: "."
  baseline:
    description: JSON report from `pqc-guard scan --format json`. When set, only new fingerprints fail the job.
    required: false
    default: ""
  fail-on:
    description: Gate threshold when no baseline is set (`never`, `critical`, or `any`).
    required: false
    default: critical
  min-severity:
    description: Minimum severity for the SARIF report and the no-baseline gate (`all` or `critical`).
    required: false
    default: all
  sarif-file:
    description: Output path for the SARIF file.
    required: false
    default: pqc-guard.sarif
  upload-artifact:
    description: Upload the SARIF file as a workflow artifact.
    required: false
    default: "true"
  upload-sarif:
    description: Upload the SARIF file to GitHub code scanning. Requires `security-events: write`.
    required: false
    default: "false"
  artifact-name:
    description: Name of the uploaded artifact.
    required: false
    default: pqc-guard-sarif

outputs:
  sarif-file:
    description: Path of the generated SARIF file.
    value: ${{ steps.scan.outputs.sarif-file }}

runs:
  using: composite
  steps:
    - name: Install Rust
      uses: dtolnay/rust-toolchain@stable

    - name: Cache Rust build
      uses: Swatinem/rust-cache@v2
      with:
        workspaces: ${{ github.action_path }}

    - name: Build pqc-guard
      shell: bash
      run: cargo build --release --locked --manifest-path "$GITHUB_ACTION_PATH/Cargo.toml"

    - name: Generate SARIF
      id: scan
      shell: bash
      env:
        INPUT_PATH: ${{ inputs.path }}
        INPUT_MIN_SEVERITY: ${{ inputs.min-severity }}
        INPUT_SARIF_FILE: ${{ inputs.sarif-file }}
      run: |
        sarif_dir="$(dirname "$INPUT_SARIF_FILE")"
        if [ "$sarif_dir" != "." ]; then
          mkdir -p "$sarif_dir"
        fi
        "$GITHUB_ACTION_PATH/target/release/pqc-guard" scan "$INPUT_PATH" \
          --format sarif \
          --min-severity "$INPUT_MIN_SEVERITY" \
          --output "$INPUT_SARIF_FILE"
        printf 'sarif-file=%s\n' "$INPUT_SARIF_FILE" >> "$GITHUB_OUTPUT"

    - name: Upload SARIF artifact
      if: ${{ inputs.upload-artifact == 'true' }}
      uses: actions/upload-artifact@v7
      with:
        name: ${{ inputs.artifact-name }}
        path: ${{ inputs.sarif-file }}
        if-no-files-found: error

    - name: Upload SARIF to code scanning
      if: ${{ inputs.upload-sarif == 'true' }}
      uses: github/codeql-action/upload-sarif@v4
      with:
        sarif_file: ${{ inputs.sarif-file }}

    - name: Enforce gate
      shell: bash
      env:
        INPUT_PATH: ${{ inputs.path }}
        INPUT_BASELINE: ${{ inputs.baseline }}
        INPUT_FAIL_ON: ${{ inputs.fail-on }}
        INPUT_MIN_SEVERITY: ${{ inputs.min-severity }}
      run: |
        bin="$GITHUB_ACTION_PATH/target/release/pqc-guard"
        if [ -n "$INPUT_BASELINE" ]; then
          "$bin" ci "$INPUT_PATH" --baseline "$INPUT_BASELINE"
        else
          "$bin" scan "$INPUT_PATH" \
            --min-severity "$INPUT_MIN_SEVERITY" \
            --fail-on "$INPUT_FAIL_ON"
        fi
```

- [ ] **Step 2: Validate the composite structure**

Run:

```bash
python3 - <<'PY'
import yaml

with open("action.yml") as f:
    action = yaml.safe_load(f)

assert action["runs"]["using"] == "composite"
assert action["inputs"], "inputs missing"
assert action["outputs"], "outputs missing"
for name, output in action["outputs"].items():
    assert "value" in output, f"output {name} has no value"
for step in action["runs"]["steps"]:
    if "run" in step:
        assert step.get("shell") == "bash", f"step {step.get('name')} has no bash shell"
    if "uses" in step:
        assert "run" not in step, f"step {step.get('name')} mixes uses and run"
for name in action["inputs"]:
    assert f"inputs.{name}" in open("action.yml").read(), f"input {name} unused"
print("action.yml structure OK")
PY
```

Expected: `action.yml structure OK`.

- [ ] **Step 3: Install and run actionlint**

```bash
go install github.com/rhysd/actionlint/cmd/actionlint@latest
"$(go env GOPATH)/bin/actionlint" action.yml
```

Expected: exit `0` with no diagnostics. If actionlint does not accept action metadata files, record that and rely on Step 2; do not weaken the structural checks.

- [ ] **Step 4: Simulate the action's commands locally**

```bash
cargo build --release --locked
./target/release/pqc-guard scan . --format sarif --min-severity all --output /tmp/pqc-guard-smoke/nested/pqc.sarif
test -s /tmp/pqc-guard-smoke/nested/pqc.sarif
./target/release/pqc-guard scan . --format json --output /tmp/pqc-guard-smoke/baseline.json
./target/release/pqc-guard ci . --baseline /tmp/pqc-guard-smoke/baseline.json
```

Expected: build succeeds; SARIF file is non-empty; `ci` prints `New: 0` and exits `0`.

- [ ] **Step 5: Commit**

```bash
git add action.yml
git commit -m "feat: add composite pqc-guard action"
```

---

### Task 2: Dogfood workflow and baseline

**Files:**
- Create: `.github/workflows/pqc-guard.yml`
- Create: `.github/pqc-baseline.json`

**Interfaces:**
- Consumes: `action.yml` from Task 1, the release binary built from the same commit.
- Produces: a push/PR workflow that scans the repository and gates on new fingerprints.

- [ ] **Step 1: Write the workflow**

```yaml
name: pqc-guard

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    name: Scan for quantum-vulnerable cryptography
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@v7

      - name: Run pqc-guard
        uses: ./
        with:
          path: .
          baseline: .github/pqc-baseline.json
```

- [ ] **Step 2: Generate the baseline from the repository root**

```bash
cargo build --release --locked
./target/release/pqc-guard scan . --format json --output .github/pqc-baseline.json
python3 - <<'PY'
import json

with open(".github/pqc-baseline.json") as f:
    baseline = json.load(f)

assert baseline["findings"], "baseline is empty; the dogfood gate would test nothing"
assert all(not finding["file_path"].startswith("target/") for finding in baseline["findings"])
print(f"{len(baseline['findings'])} baseline findings")
PY
```

Expected: a non-empty findings count, no `target/` paths.

- [ ] **Step 3: Prove the dogfood gate locally**

```bash
./target/release/pqc-guard ci . --baseline .github/pqc-baseline.json
```

Expected: `New: 0`, exit `0`.

Then add a temporary vulnerable file outside the repository tree, or use a temporary scan root, to prove the gate fails. Do not commit it:

```bash
tmp="$(mktemp -d)"
printf 'package tmp\n\nimport (\n\t"crypto/rand"\n\t"crypto/rsa"\n)\n\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n' > "$tmp/new.go"
set +e
./target/release/pqc-guard ci "$tmp" --baseline .github/pqc-baseline.json
code=$?
set -e
test "$code" -eq 1
rm -rf "$tmp"
```

Expected: `NEW` lines, exit `1`. (A temporary root intentionally produces all-new findings, which still proves the gate.)

- [ ] **Step 4: Validate the workflow YAML and actionlint**

```bash
python3 - <<'PY'
import yaml

class Loader(yaml.SafeLoader):
    pass

# Keep the `on` key as a string instead of PyYAML's YAML 1.1 boolean.
Loader.yaml_implicit_resolvers = {
    key: [resolver for resolver in value if resolver[0] != "tag:yaml.org,2002:bool"]
    for key, value in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
with open(".github/workflows/pqc-guard.yml") as f:
    workflow = yaml.load(f, Loader=Loader)

assert "on" in workflow
assert workflow["permissions"]["contents"] == "read"
job = workflow["jobs"]["scan"]
assert job["runs-on"] == "ubuntu-latest"
assert any(step.get("uses") == "./" for step in job["steps"])
print("workflow structure OK")
PY
"$(go env GOPATH)/bin/actionlint" .github/workflows/pqc-guard.yml
```

Expected: `workflow structure OK` and no actionlint diagnostics.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/pqc-guard.yml .github/pqc-baseline.json
git commit -m "ci: dogfood pqc-guard on pushes and pull requests"
```

---

### Task 3: README and final verification

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: the action and workflow from Tasks 1–2.
- Produces: user-facing usage, input/output tables, permissions, and caveats.

- [ ] **Step 1: Add a GitHub Action section to `README.md`**

Place it after "Baselines and CI" and before "MCP server". Include:

- A complete workflow example with `actions/checkout@v7` and `uses: bigwalkdoe/pqc-guard@feat/weeks-1-2`, `path: .`, and `baseline: .github/pqc-baseline.json`.
- `permissions: contents: read` in the example.
- The input table from the design (defaults and allowed values).
- The `sarif-file` output.
- Gate rules: baseline → new fingerprints only; no baseline → `fail-on`; `min-severity` filters SARIF and the no-baseline gate, while baseline mode compares the full scan.
- Artifact upload is on by default; `upload-sarif: true` needs `security-events: write` and GitHub Advanced Security on private repositories.
- Uploads happen before the gate, so a failing scan still produces the SARIF artifact.
- Baseline creation with `pqc-guard scan . --format json --output .github/pqc-baseline.json` from the same root.
- The action builds from source and requires a checked-out repository.

- [ ] **Step 2: Run the full verification**

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
"$(go env GOPATH)/bin/actionlint" .github/workflows/pqc-guard.yml
./target/release/pqc-guard ci . --baseline .github/pqc-baseline.json
```

Expected: every command exits `0`; all tests pass; `ci` reports `New: 0`.

- [ ] **Step 3: Re-read the diff against the spec**

Check §5 inputs/outputs and step order, §6 dogfood behavior, §7 permissions, and §9 validation. Fix any drift before committing.

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: document the pqc-guard GitHub Action"
```

---

## Self-Review Notes

- **Spec coverage:** action contract and step order (§5) in Task 1; dogfood workflow and baseline (§6) in Task 2; permissions and README caveats (§7) in Task 3; third-party refs (§8) in Tasks 1–2; validation (§9) in Tasks 1–3.
- **Deliberate trims:** no release pipeline, no Docker/JS action, no Windows support, no `ci --min-severity`, no automatic baseline update.
- **Interface consistency:** input names match between `action.yml`, the design table, the dogfood workflow, and README; the gate uses the same `baseline`/`fail-on`/`min-severity` values everywhere.
- **Review focus tests:** structural assertions (Task 1 Step 2), gate ordering by step position in `action.yml` (Task 1 Step 1), local pass/fail proof (Task 2 Step 3), and baseline root consistency (Task 2 Step 2).

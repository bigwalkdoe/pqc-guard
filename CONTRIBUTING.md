# Contributing

## Prerequisites

- Rust toolchain (stable; `rust-version = 1.85` in `Cargo.toml`).
- `cargo`, `rustfmt`, `clippy`.

## Build

```bash
cargo build
cargo build --release --locked
```

## Test

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All three must pass before a change is considered complete. The CI workflow runs the same gates plus the action dogfood.

## Project layout

- `src/` — library and binary.
- `tests/` — integration tests; `tests/fixtures/` holds per-language samples.
- `rules/*.scm` — tree-sitter queries; every capture must have a rule in `src/scanner/rules.rs` (enforced by `tests/engine.rs`).
- `playbooks/` — embedded migration recipes.
- `docs/` — design specs, plans, and architecture notes.
- `.github/` — CI workflow and committed baseline.

## Commit conventions

- Use conventional-ish prefixes seen in history: `feat:`, `fix:`, `docs:`, `ci:`, `refactor:`.
- Keep commits focused; one logical change per commit.
- Commit identity used in this repo: `pqc-guard <dev@localhost>` (see git history).
- Do not commit `target/`, `.worktrees/`, or generated artifacts except the committed baseline.

## Adding a rule

1. Add the tree-sitter query to `rules/{go,python,rust}.scm`.
2. Add the rule metadata and replacement guidance in `src/scanner/rules.rs`.
3. Add/extend fixtures under `tests/fixtures/` and a test in the matching `tests/*_rules.rs`.
4. Run the full gates.

## Baselines

Create with `pqc-guard scan . --format json --output pqc-baseline.json`. Compare with `pqc-guard ci . --baseline pqc-baseline.json`. Baselines must be created and compared from the same root; fingerprints include the scan-relative path.

## Design docs

Design specs and implementation plans live in `docs/superpowers/specs/` and `docs/superpowers/plans/`. New increments follow the brainstorm → spec → plan → TDD → review flow.

# pqc-guard — SaaS dashboard design

Date: 2026-12-09
Status: proposed
Scope: add an org-wide drift dashboard as a second binary (`pqc-guard-dashboard`) in this repository. Ingests the existing scan JSON, stores per-repo/per-commit reports in SQLite, and shows a drift view. No changes to the scanner, CBOM, SARIF, MCP, or baseline contracts.

## 1. Intent

The scanner and CI gate catch regressions per repo. An org running it across many repos has no single place to see drift: which repos are getting worse, which findings are new, which are resolved. The dashboard aggregates scan reports and shows trends.

## 2. Goals

- A separate binary `pqc-guard-dashboard` (feature-gated or its own target) serving an HTTP API + a small web UI.
- Ingest `ScanReport` JSON via `POST /api/reports` (repo, commit, branch, report).
- Store reports in SQLite (one row per (repo, commit)).
- Endpoints: list repos, list reports for a repo, drift summary (new/resolved/remaining vs previous commit).
- Web UI: repo list with latest counts and a per-repo timeline of findings.
- Reuse `pqc_guard::scanner::ScanReport` as the wire format.

## 3. Non-goals

- Authentication/multi-tenancy beyond a shared API token (v1).
- Hosted SaaS billing, user accounts, or org management.
- Re-implementing scan logic in the dashboard (it only stores/reports).
- Real-time push; polling is fine.

## 4. Stack

- Axum (HTTP), tokio (already a dependency), sqlx with sqlite (new deps behind a `dashboard` feature or a separate crate).
- Frontend: a single HTML file with vanilla JS + fetch, embedded via `include_str!`.
- Storage: SQLite file path from `--db` (default `./pqc-guard.db`).

## 5. Data model

- `repos(name TEXT PRIMARY KEY)`
- `reports(id INTEGER PK, repo TEXT FK, commit TEXT, branch TEXT, scanned_at TEXT, report_json TEXT, UNIQUE(repo, commit))`

Drift is computed on read by comparing fingerprints of consecutive reports (reuse `baseline::compare`).

## 6. API

- `POST /api/reports` body `{ repo, commit, branch?, report }` → 201.
- `GET /api/repos` → list with latest counts.
- `GET /api/repos/:repo/reports` → list of reports (id, commit, branch, scanned_at, counts).
- `GET /api/repos/:repo/drift?from=&to=` → comparison between two reports (default: last two).
- `GET /` → embedded UI.

Auth: `Authorization: Bearer <token>` where token from `--token` or env `PQC_DASHBOARD_TOKEN`. If unset, open (dev mode).

## 7. Testing and validation

- Unit tests for storage + drift computation using temp SQLite.
- Integration test: ingest two reports, check drift counts.
- `cargo build --features dashboard` (or separate binary) gates.

## 8. Done when

- Dashboard binary builds and runs locally.
- Ingest + drift endpoints work and are tested.
- UI shows repo list and a per-repo timeline.
- README documents running it.
- Pushed to main.

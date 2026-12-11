use std::sync::Mutex;

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::baseline::{self, Comparison};
use crate::scanner::ScanReport;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRow {
    pub id: i64,
    pub repo: String,
    pub commit: String,
    pub branch: Option<String>,
    pub scanned_at: String,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoSummary {
    pub org: String,
    pub name: String,
    pub latest_commit: Option<String>,
    pub total: usize,
    pub critical: usize,
    pub moderate: usize,
    pub report_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub commit: String,
    pub scanned_at: String,
    pub total: usize,
    pub critical: usize,
    pub moderate: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftResult {
    pub from_commit: String,
    pub to_commit: String,
    pub resolved: usize,
    pub remaining: usize,
    pub new: usize,
    pub new_findings: Vec<String>,
}

pub struct Storage {
    conn: Mutex<Connection>,
}

type RepoRow = (String, String, Option<String>, Option<String>, i64);

impl Storage {
    pub fn open(path: &str) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init()?;
        Ok(storage)
    }

    fn init(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS orgs (name TEXT PRIMARY KEY, created_at TEXT NOT NULL, tier TEXT NOT NULL DEFAULT 'community');
             CREATE TABLE IF NOT EXISTS repos (name TEXT PRIMARY KEY, org TEXT NOT NULL DEFAULT 'default');
             CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repo TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                branch TEXT,
                scanned_at TEXT NOT NULL,
                report_json TEXT NOT NULL,
                UNIQUE(repo, commit_sha),
                FOREIGN KEY(repo) REFERENCES repos(name)
             );",
        )?;
        // Backfill org column for older schemas.
        let _ = conn.execute(
            "ALTER TABLE repos ADD COLUMN org TEXT NOT NULL DEFAULT 'default'",
            [],
        );
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES ('default', ?1)",
            params![chrono::Utc::now().to_rfc3339()],
        )?;
        let _ = conn.execute(
            "ALTER TABLE orgs ADD COLUMN tier TEXT NOT NULL DEFAULT 'community'",
            [],
        );
        Ok(())
    }

    pub fn insert_report(
        &self,
        org: &str,
        repo: &str,
        commit: &str,
        branch: Option<&str>,
        report: &ScanReport,
    ) -> Result<i64, StorageError> {
        let json = serde_json::to_string(report)?;
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES (?1, ?2)",
            params![org, now],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO repos(name, org) VALUES (?1, ?2)",
            params![repo, org],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO reports(repo, commit_sha, branch, scanned_at, report_json) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![repo, commit, branch, now, json],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_repos(&self, org: Option<&str>) -> Result<Vec<RepoSummary>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let sql = if org.is_some() {
            "SELECT r.name, r.org,
                    (SELECT commit_sha FROM reports WHERE repo = r.name ORDER BY id DESC LIMIT 1),
                    (SELECT report_json FROM reports WHERE repo = r.name ORDER BY id DESC LIMIT 1),
                    (SELECT COUNT(*) FROM reports WHERE repo = r.name)
             FROM repos r WHERE r.org = ?1 ORDER BY r.name"
        } else {
            "SELECT r.name, r.org,
                    (SELECT commit_sha FROM reports WHERE repo = r.name ORDER BY id DESC LIMIT 1),
                    (SELECT report_json FROM reports WHERE repo = r.name ORDER BY id DESC LIMIT 1),
                    (SELECT COUNT(*) FROM reports WHERE repo = r.name)
             FROM repos r ORDER BY r.name"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows: Vec<RepoRow> = if let Some(o) = org
        {
            stmt.query_map(params![o], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut out = Vec::new();
        for r in rows {
            let (name, org, latest_commit, report_json, count) = r;
            let (total, critical, moderate) = match report_json {
                Some(j) => serde_json::from_str::<ScanReport>(&j)
                    .map(|rep| (rep.counts.total, rep.counts.critical, rep.counts.moderate))
                    .unwrap_or((0, 0, 0)),
                None => (0, 0, 0),
            };
            out.push(RepoSummary {
                org,
                name,
                latest_commit,
                total,
                critical,
                moderate,
                report_count: count as usize,
            });
        }
        Ok(out)
    }

    pub fn set_org_tier(&self, org: &str, tier: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO orgs(name, created_at) VALUES (?1, ?2)",
            params![org, chrono::Utc::now().to_rfc3339()],
        )?;
        conn.execute(
            "UPDATE orgs SET tier = ?1 WHERE name = ?2",
            params![tier, org],
        )?;
        Ok(())
    }

    pub fn get_org_tier(&self, org: &str) -> Result<String, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT tier FROM orgs WHERE name = ?1")?;
        let tier: String = stmt.query_row(params![org], |r| r.get(0))?;
        Ok(tier)
    }

    pub fn list_reports(&self, repo: &str) -> Result<Vec<ReportRow>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, repo, commit_sha, branch, scanned_at, report_json FROM reports WHERE repo = ?1 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![repo], |row| {
            let id: i64 = row.get(0)?;
            let repo: String = row.get(1)?;
            let commit: String = row.get(2)?;
            let branch: Option<String> = row.get(3)?;
            let scanned_at: String = row.get(4)?;
            let report_json: String = row.get(5)?;
            Ok((id, repo, commit, branch, scanned_at, report_json))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (id, repo, commit, branch, scanned_at, report_json) = r?;
            let report: ScanReport = serde_json::from_str(&report_json)?;
            out.push(ReportRow {
                id,
                repo,
                commit,
                branch,
                scanned_at,
                report,
            });
        }
        Ok(out)
    }

    pub fn drift(
        &self,
        repo: &str,
        from: Option<i64>,
        to: Option<i64>,
    ) -> Result<DriftResult, StorageError> {
        let reports = self.list_reports(repo)?;
        if reports.len() < 2 {
            return Err(StorageError::NotFound("need at least two reports".into()));
        }
        let to_report = match to {
            Some(id) => reports
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound("to report not found".into()))?,
            None => reports[0].clone(),
        };
        let from_report = match from {
            Some(id) => reports
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound("from report not found".into()))?,
            None => reports[1].clone(),
        };
        let comparison: Comparison = baseline::compare(&to_report.report, &from_report.report);
        let new_findings = comparison
            .new
            .iter()
            .map(|f| {
                format!(
                    "{}:{} {} {}",
                    f.file_path,
                    f.line_start,
                    f.risk.as_str(),
                    f.primitive
                )
            })
            .collect();
        Ok(DriftResult {
            from_commit: from_report.commit,
            to_commit: to_report.commit,
            resolved: comparison.resolved.len(),
            remaining: comparison.remaining.len(),
            new: comparison.new.len(),
            new_findings,
        })
    }

    pub fn timeline(&self, repo: &str) -> Result<Vec<TimelinePoint>, StorageError> {
        let reports = self.list_reports(repo)?;
        // list_reports returns newest first; reverse to chronological.
        let mut pts: Vec<TimelinePoint> = reports
            .into_iter()
            .rev()
            .map(|r| TimelinePoint {
                commit: r.commit,
                scanned_at: r.scanned_at,
                total: r.report.counts.total,
                critical: r.report.counts.critical,
                moderate: r.report.counts.moderate,
            })
            .collect();
        let _ = &mut pts;
        Ok(pts)
    }
}

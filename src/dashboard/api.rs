use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
};
use serde::Deserialize;

use crate::dashboard::{billing, paystack, sso, storage::Storage, ui};
use crate::scanner::ScanReport;

#[derive(Deserialize)]
pub struct OrgQuery {
    pub org: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub token: Option<String>,
    pub webhook_url: Option<String>,
    pub audit_log: Option<String>,
    pub rate: Arc<std::sync::Mutex<(u32, std::time::Instant)>>,
}

#[derive(Deserialize)]
pub struct IngestBody {
    pub org: Option<String>,
    pub repo: String,
    pub commit: String,
    pub branch: Option<String>,
    pub report: ScanReport,
}

#[derive(Deserialize)]
pub struct DriftQuery {
    pub from: Option<i64>,
    pub to: Option<i64>,
}

fn check_auth(state: &AppState, headers: &axum::http::HeaderMap) -> Result<(), StatusCode> {
    let Some(token) = &state.token else {
        return Ok(());
    };
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if provided == Some(token.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/repos", get(list_repos))
        .route("/api/repos/:repo/reports", get(list_reports))
        .route("/api/repos/:repo/drift", get(drift))
        .route("/api/repos/:repo/timeline", get(timeline))
        .route("/api/reports", post(ingest))
        .merge(billing::router())
        .merge(sso::router())
        .merge(paystack::router())
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html(ui::HTML)
}

async fn list_repos(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::RepoSummary>>, StatusCode> {
    check_auth(&state, &headers)?;
    state
        .storage
        .list_repos(q.org.as_deref())
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_reports(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::ReportRow>>, StatusCode> {
    check_auth(&state, &headers)?;
    state
        .storage
        .list_reports(&repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn drift(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<DriftQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::DriftResult>, StatusCode> {
    check_auth(&state, &headers)?;
    state
        .storage
        .drift(&repo, q.from, q.to)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

async fn timeline(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::TimelinePoint>>, StatusCode> {
    check_auth(&state, &headers)?;
    state
        .storage
        .timeline(&repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn ingest(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<IngestBody>,
) -> Result<StatusCode, StatusCode> {
    // Simple rate limit: 60 requests per minute globally.
    {
        let mut r = state.rate.lock().unwrap();
        let now = std::time::Instant::now();
        if now.duration_since(r.1).as_secs() >= 60 {
            *r = (0, now);
        }
        if r.0 >= 60 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        r.0 += 1;
    }
    check_auth(&state, &headers)?;
    let org = body.org.as_deref().unwrap_or("default");
    // Tier enforcement: check repo count against tier limit.
    let tier_str = state
        .storage
        .get_org_tier(org)
        .unwrap_or_else(|_| "community".to_string());
    let tier = crate::dashboard::billing::Tier::from_str_value(&tier_str);
    let repos = state.storage.list_repos(Some(org)).unwrap_or_default();
    if repos.len() >= tier.max_repos() && !repos.iter().any(|r| r.name == body.repo) {
        return Err(StatusCode::FORBIDDEN);
    }
    state
        .storage
        .insert_report(
            org,
            &body.repo,
            &body.commit,
            body.branch.as_deref(),
            &body.report,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let Some(url) = &state.webhook_url {
        if let Ok(drift) = state.storage.drift(&body.repo, None, None) {
            if drift.new > 0 {
                let payload = serde_json::json!({
                    "repo": body.repo,
                    "commit": body.commit,
                    "new_findings": drift.new,
                    "details": drift.new_findings,
                });
                let _ = reqwest::blocking::Client::new()
                    .post(url)
                    .json(&payload)
                    .send();
            }
        }
    }
    if let Some(path) = &state.audit_log {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(
                f,
                "{} {} {} {}",
                chrono::Utc::now().to_rfc3339(),
                body.repo,
                body.commit,
                StatusCode::CREATED
            );
        }
    }
    Ok(StatusCode::CREATED)
}

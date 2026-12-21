use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex as StdMutex},
    time::Instant,
};

use axum::{
    Form, Json, Router,
    extract::{Path, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use base64::Engine;
use serde::Deserialize;

use crate::dashboard::{
    billing, compliance, github, paystack, remediation, sso, storage::Storage, stripe, ui,
};
use crate::scanner::ScanReport;

const AUTH_COOKIE: &str = "pqc_token";
const LOGIN_PATH: &str = "/login";
const HEALTH_PATH: &str = "/healthz";
/// Routes that are reachable without a dashboard session. Every other route is protected by
/// the global authentication layer below. Public callbacks must verify provider authenticity
/// themselves (Paystack HMAC, OIDC state nonce).
const PUBLIC_PATHS: &[&str] = &[
    HEALTH_PATH,
    LOGIN_PATH,
    "/logout",
    "/api/paystack/webhook",
    "/api/sso/login",
    "/api/sso/callback",
    "/api/sso/saml/acs",
];

#[derive(Deserialize)]
pub struct OrgQuery {
    pub org: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub token: Option<String>,
    pub auth_required: bool,
    /// Optional per-tenant bearer token -> org mapping. When set, tenant identity is
    /// derived from the authenticated token and request-supplied org values are ignored.
    pub tenants: Arc<HashMap<String, String>>,
    /// Per-tenant role mapping (token -> "admin" or "viewer"). Global token is admin.
    pub tenant_roles: Arc<HashMap<String, String>>,
    /// Set the `Secure` attribute on session cookies when serving over TLS.
    pub secure_cookies: bool,
    /// Pending OIDC `state` nonces -> (org, issued_at). Consumed once by the callback.
    pub sso_states: Arc<StdMutex<HashMap<String, (String, Instant)>>>,
    pub webhook_url: Option<String>,
    pub audit_log: Option<String>,
    /// Optional GitHub token used by the automated PR remediation bot to open real PRs.
    /// When absent, remediation endpoints degrade gracefully (preview only / 503).
    pub github_token: Option<String>,
    /// GitHub API base URL used by the remediation bot (defaults to api.github.com).
    pub github_base_url: Option<String>,
    pub rate: Arc<StdMutex<(u32, Instant)>>,
}

#[derive(Deserialize)]
pub struct BatchIngestBody {
    pub reports: Vec<IngestBody>,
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
    pub org: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
}

fn credential_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(token.to_string());
    }
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let (name, value) = part.trim().split_once('=')?;
        if name == AUTH_COOKIE {
            return base64::engine::general_purpose::STANDARD
                .decode(value.trim())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok());
        }
    }
    None
}

fn token_is_valid(state: &AppState, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if let Some(configured) = &state.token {
        if !configured.is_empty() && configured == token {
            return true;
        }
    }
    if state.tenants.contains_key(token) {
        return true;
    }
    state.storage.validate_tenant_token(token).is_some()
}

pub(crate) fn check_auth(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<(), StatusCode> {
    if !state.auth_required {
        return Ok(());
    }
    match credential_from_headers(headers) {
        Some(token) if token_is_valid(state, &token) => Ok(()),
        // Fail closed: auth is required but no valid credential was presented.
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Resolve the authenticated tenant org for a request.
///
/// When per-tenant tokens are configured, the org is derived from the credential and any
/// request-supplied org value is ignored. The global admin token resolves to `None`, which
/// lets an operator select an org explicitly. Without per-tenant tokens `None` is returned and
/// the request-scoped `org` value is used (loopback development or single-tenant deployments).
pub(crate) fn authenticated_org(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<Option<String>, StatusCode> {
    if state.tenants.is_empty() {
        return Ok(None);
    }
    let provided = credential_from_headers(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if state.token.as_deref() == Some(provided.as_str()) {
        return Ok(None);
    }
    if let Some(org) = state.tenants.get(&provided).cloned() {
        return Ok(Some(org));
    }
    if let Some((org, _)) = state.storage.validate_tenant_token(&provided) {
        return Ok(Some(org));
    }
    Err(StatusCode::UNAUTHORIZED)
}

/// Reject a request that tries to act on an organization other than its authenticated tenant.
/// Resolve the authenticated tenant's role ("admin" or "viewer"). Global token and
/// unauthenticated (loopback) deployments are treated as admin.
pub(crate) fn authenticated_role(state: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(provided) = credential_from_headers(headers) {
        if state.token.as_deref() == Some(provided.as_str()) {
            return "admin".to_string();
        }
        if let Some(role) = state.tenant_roles.get(&provided) {
            return role.clone();
        }
        if let Some((_, role)) = state.storage.validate_tenant_token(&provided) {
            return role;
        }
    }
    if state.tenants.is_empty() {
        return "admin".to_string();
    }
    "viewer".to_string()
}

pub(crate) fn require_admin(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<(), StatusCode> {
    if authenticated_role(state, headers) == "admin" {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// Require the global (operator) admin. Tenant-scoped admin tokens are not sufficient because
/// global routes expose cross-tenant information or control.
pub(crate) fn require_global_admin(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<(), StatusCode> {
    let provided = credential_from_headers(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if state.token.as_deref() == Some(provided.as_str()) {
        return Ok(());
    }
    // Resolve stored token roles before the empty-map fallback: a
    // database-issued tenant token must not act as global admin even when no
    // static tenants are configured.
    if state.tenants.is_empty() && state.storage.validate_tenant_token(&provided).is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.tenants.is_empty() {
        return require_admin(state, headers);
    }
    Err(StatusCode::FORBIDDEN)
}

pub(crate) fn authorize_org(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    requested: &str,
) -> Result<(), StatusCode> {
    match authenticated_org(state, headers)? {
        Some(org) if org != requested => Err(StatusCode::FORBIDDEN),
        _ => Ok(()),
    }
}

fn is_public_path(path: &str) -> bool {
    PUBLIC_PATHS.contains(&path)
}

/// Global authentication boundary. Only explicitly public routes (health probe, login page,
/// provider callbacks that verify their own signatures/state) bypass the session check.
async fn auth_layer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if is_public_path(req.uri().path()) {
        return next.run(req).await;
    }
    if check_auth(&state, req.headers()).is_ok() {
        return next.run(req).await;
    }
    if req.method() == axum::http::Method::GET && req.uri().path() == "/" {
        return Redirect::to(LOGIN_PATH).into_response();
    }
    StatusCode::UNAUTHORIZED.into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
}

async fn login_page() -> Html<&'static str> {
    Html(ui::LOGIN_HTML)
}

async fn login_submit(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    if !state.auth_required {
        return Redirect::to("/").into_response();
    }
    if !token_is_valid(&state, form.token.trim()) {
        return (StatusCode::UNAUTHORIZED, Html(ui::LOGIN_HTML)).into_response();
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(form.token.trim());
    let secure = if state.secure_cookies { "; Secure" } else { "" };
    let cookie = format!(
        "{AUTH_COOKIE}={encoded}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800{secure}"
    );
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn logout() -> Response {
    let cookie = format!("{AUTH_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    ([(header::SET_COOKIE, cookie)], Redirect::to(LOGIN_PATH)).into_response()
}

async fn health() -> &'static str {
    "ok"
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route(HEALTH_PATH, get(health))
        .route(LOGIN_PATH, get(login_page).post(login_submit))
        .route("/logout", get(logout))
        .route("/api/repos", get(list_repos))
        .route("/api/overview", get(org_overview))
        .route("/api/org/aggregate", get(org_aggregate))
        .route(
            "/api/compliance/evidence-pack",
            get(compliance_evidence_pack),
        )
        .route("/api/export", get(export_report))
        .route("/api/export/csv", get(export_csv))
        .route("/api/tier", get(get_tier).post(set_tier))
        .route("/api/alerts", get(list_alerts))
        .route("/api/version", get(version_info))
        .route("/api/scan/container", post(scan_container))
        .route("/api/scan/container/diff", post(scan_container_diff))
        .route("/api/onboard", post(onboard))
        .route("/api/webhook/test", post(test_webhook))
        .route("/api/config", get(dashboard_config))
        .route("/api/orgs", get(list_orgs))
        .route("/api/orgs/:org", delete(delete_org))
        .route("/api/stats", get(stats))
        .route("/api/compare", get(compare_repos))
        .route("/api/top-findings", get(top_findings))
        .route("/api/history", get(scan_history))
        .route("/api/health", get(detailed_health))
        .route("/api/findings", get(search_findings))
        .route("/api/repos/:repo/reports", get(list_reports))
        .route("/api/repos/:repo/reports/:id", get(get_report))
        .route("/api/repos/:repo", delete(delete_repo))
        .route("/api/repos/:repo/drift", get(drift))
        .route("/api/repos/:repo/timeline", get(timeline))
        .route("/api/repos/:repo/remediation", get(remediation_plan))
        .route("/api/repos/:repo/findings", get(repo_findings))
        .route("/api/repos/:repo/summary", get(repo_summary))
        .route("/api/repos/:repo/pr-template", get(pr_template))
        .route("/api/repos/:repo/pr-remediation", get(pr_remediation))
        .route(
            "/api/repos/:repo/pr-remediation",
            post(pr_remediation_create),
        )
        .route("/api/repos/:repo/workflow", get(workflow_template))
        .route("/api/reports", post(ingest))
        .route("/api/reports/batch", post(ingest_batch))
        .merge(billing::router())
        .merge(compliance::router())
        .merge(sso::router())
        .merge(paystack::router())
        .merge(stripe::router())
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer))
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
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let mut repos = state
        .storage
        .list_repos(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(repos.len());
    if offset < repos.len() {
        repos = repos.into_iter().skip(offset).take(limit).collect();
    } else {
        repos.clear();
    }
    Ok(Json(repos))
}

#[derive(Deserialize)]
struct TierBody {
    org: Option<String>,
    tier: String,
}

#[derive(Deserialize)]
struct CompareQuery {
    org: Option<String>,
    repo1: String,
    repo2: String,
}

#[derive(Deserialize)]
struct FindingsQuery {
    org: Option<String>,
    q: Option<String>,
}

async fn search_findings(
    State(state): State<AppState>,
    Query(q): Query<FindingsQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::FindingHit>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let query = q.q.unwrap_or_default();
    let hits = state
        .storage
        .search_findings(&org, &query)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(hits))
}

async fn detailed_health(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let storage_ok = state.storage.list_repos("default").is_ok();
    Ok(Json(serde_json::json!({
        "status": if storage_ok { "ok" } else { "degraded" },
        "storage": storage_ok,
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

#[derive(Deserialize)]
struct TopQuery {
    org: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    org: Option<String>,
    limit: Option<usize>,
}

async fn scan_history(
    State(state): State<AppState>,
    Query(q): Query<HistoryQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::ScanHistoryEntry>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let limit = q.limit.unwrap_or(50);
    state
        .storage
        .scan_history(&org, limit)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn top_findings(
    State(state): State<AppState>,
    Query(q): Query<TopQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::TopFinding>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let limit = q.limit.unwrap_or(20);
    state
        .storage
        .top_findings(&org, limit)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn compare_repos(
    State(state): State<AppState>,
    Query(q): Query<CompareQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let a = state
        .storage
        .list_repos(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .find(|r| r.name == q.repo1);
    let b = state
        .storage
        .list_repos(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .find(|r| r.name == q.repo2);
    Ok(Json(serde_json::json!({"repo1": a, "repo2": b})))
}

async fn stats(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    require_global_admin(&state, &headers)?;
    let (orgs, repos, reports) = state
        .storage
        .stats()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        serde_json::json!({"orgs": orgs, "repos": repos, "reports": reports}),
    ))
}

async fn delete_org(
    State(state): State<AppState>,
    Path(org): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, StatusCode> {
    check_auth(&state, &headers)?;
    require_admin(&state, &headers)?;
    authorize_org(&state, &headers, &org)?;
    state
        .storage
        .delete_org(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_orgs(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::OrgInfo>>, StatusCode> {
    check_auth(&state, &headers)?;
    require_global_admin(&state, &headers)?;
    state
        .storage
        .list_orgs()
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn dashboard_config(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    require_global_admin(&state, &headers)?;
    Ok(Json(serde_json::json!({
        "auth_required": state.auth_required,
        "secure_cookies": state.secure_cookies,
        "tenant_count": state.tenants.len(),
        "webhook_configured": state.webhook_url.is_some(),
        "audit_log_configured": state.audit_log.is_some(),
        "sso_states_pending": state.sso_states.lock().unwrap().len(),
    })))
}

async fn test_webhook(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, StatusCode> {
    check_auth(&state, &headers)?;
    require_global_admin(&state, &headers)?;
    let url = state.webhook_url.clone().ok_or(StatusCode::BAD_REQUEST)?;
    let payload = serde_json::json!({"event": "test", "message": "pqc-guard webhook test"});
    let res = reqwest::blocking::Client::new()
        .post(&url)
        .json(&payload)
        .send();
    match res {
        Ok(r) if r.status().is_success() => Ok(StatusCode::NO_CONTENT),
        _ => Err(StatusCode::BAD_GATEWAY),
    }
}

#[derive(Deserialize)]
struct OnboardBody {
    org: String,
    tier: Option<String>,
}

async fn onboard(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<OnboardBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    require_global_admin(&state, &headers)?;
    if body.org.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let tier = body.tier.clone().unwrap_or_else(|| "community".to_string());
    state
        .storage
        .set_org_tier(&body.org, &tier)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let token = state
        .storage
        .issue_tenant_token(&body.org, "admin")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "org": body.org,
        "token": token,
        "tier": tier,
    })))
}

#[derive(Deserialize)]
struct ContainerScanBody {
    dockerfile: String,
    org: Option<String>,
    repo: Option<String>,
}

/// Pure helper: baseline-aware diff between current and baseline finding counts.
pub fn container_baseline_diff(current: usize, baseline: usize) -> (usize, i64) {
    let new = current.saturating_sub(baseline);
    let delta = current as i64 - baseline as i64;
    (new, delta)
}

async fn scan_container(
    Json(body): Json<ContainerScanBody>,
) -> Json<Vec<crate::scanner::container::ContainerFinding>> {
    Json(crate::scanner::container::scan_dockerfile(&body.dockerfile))
}

async fn scan_container_diff(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<ContainerScanBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let findings = crate::scanner::container::scan_dockerfile(&body.dockerfile);
    let current = findings.len();
    // Derive the tenant from the credential when per-tenant tokens are configured.
    // Request-supplied org values must never be able to read another tenant's
    // baseline; only the global operator (or a single-tenant/loopback deployment)
    // may name an org explicitly.
    let org = match authenticated_org(&state, &headers)? {
        Some(org) => org,
        None => body.org.clone().unwrap_or_else(|| "default".to_string()),
    };
    let baseline = if let Some(repo) = body.repo.as_deref() {
        state
            .storage
            .list_reports(&org, repo)
            .ok()
            .and_then(|rs| rs.last().map(|r| r.report.findings.len()))
            .unwrap_or(0)
    } else {
        0
    };
    let (new_findings, delta) = container_baseline_diff(current, baseline);
    Ok(Json(serde_json::json!({
        "current": current,
        "baseline": baseline,
        "new_findings": new_findings,
        "delta": delta,
        "findings": findings,
    })))
}

async fn version_info() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "name": "pqc-guard",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn list_alerts(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<String>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let repos = state
        .storage
        .list_repos(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut alerts = Vec::new();
    for r in repos {
        if r.critical > 0 {
            alerts.push(format!("{}: {} critical findings", r.name, r.critical));
        }
    }
    Ok(Json(alerts))
}

async fn get_tier(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let tier = state
        .storage
        .get_org_tier(&org)
        .unwrap_or_else(|_| "community".to_string());
    Ok(Json(serde_json::json!({"org": org, "tier": tier})))
}

async fn set_tier(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<TierBody>,
) -> Result<StatusCode, StatusCode> {
    check_auth(&state, &headers)?;
    // Tier changes are privileged: tenant admins must not be able to grant
    // themselves paid tiers (or otherwise edit billing state). Only the global
    // operator may set tiers; changes for paying customers come from signed
    // payment webhooks.
    require_global_admin(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(body.org)
        .unwrap_or_else(|| "default".to_string());
    let tier = body.tier.trim().to_ascii_lowercase();
    if !matches!(tier.as_str(), "community" | "team" | "enterprise") {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .storage
        .set_org_tier(&org, &tier)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn export_csv(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let overview = state
        .storage
        .org_overview(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut csv = String::from("repo,findings,critical,moderate,last_commit,last_scanned_at\n");
    for r in &overview.repos {
        csv.push_str(&format!(
            "{},{},{},{},{},{}\n",
            r.name,
            r.total,
            r.critical,
            r.moderate,
            r.latest_commit.clone().unwrap_or_default(),
            r.last_scanned_at.clone().unwrap_or_default()
        ));
    }
    let mut resp = Response::new(csv.into());
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, "text/csv".parse().unwrap());
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"pqc-guard-{}.csv\"", org)
            .parse()
            .unwrap(),
    );
    Ok(resp)
}

async fn export_report(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Response, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let overview = state
        .storage
        .org_overview(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let body =
        serde_json::to_string_pretty(&overview).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut resp = Response::new(body.into());
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"pqc-guard-{}.json\"", org)
            .parse()
            .unwrap(),
    );
    Ok(resp)
}

async fn org_overview(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::OrgOverview>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .org_overview(&org)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn org_aggregate(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::ReportRow>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    crate::dashboard::billing::require_min_tier(
        &state,
        &org,
        crate::dashboard::billing::Tier::Team,
    )?;
    state
        .storage
        .org_aggregate(&org)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub fn sign_evidence_pack(body: &[u8], secret: &str) -> String {
    use ring::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let sig = hmac::sign(&key, body);
    sig.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Minimum accepted length for a deployment-specific evidence signing secret.
const MIN_EVIDENCE_SECRET_LEN: usize = 8;

/// Publicly known / default secrets that must never be used to sign evidence.
const WEAK_EVIDENCE_SECRETS: &[&str] = &[
    "dev-evidence-secret",
    "changeme",
    "secret",
    "password",
    "development",
    "dev",
];

/// Return the configured evidence-signing secret, failing closed when it is
/// missing, too short, or still one of the publicly known defaults.
///
/// Evidence signatures must never be produced with a key that is public in the
/// source tree, so callers that emit signed artifacts must use this and treat
/// the error as a hard failure.
pub fn evidence_signing_secret() -> Result<String, StatusCode> {
    match std::env::var("EVIDENCE_SIGNING_SECRET") {
        Ok(secret)
            if secret.len() >= MIN_EVIDENCE_SECRET_LEN
                && !WEAK_EVIDENCE_SECRETS.contains(&secret.as_str()) =>
        {
            Ok(secret)
        }
        _ => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Secret used by internal compliance assessment helpers.
///
/// When no strong secret is configured we sign with a random per-process key
/// instead of a public constant: assessments remain deterministic within a
/// process and are never forgeable with a publicly known key. HTTP evidence
/// endpoints use [`evidence_signing_secret`] and fail closed instead.
pub fn evidence_signing_secret_lenient() -> String {
    if let Ok(secret) = std::env::var("EVIDENCE_SIGNING_SECRET") {
        if secret.len() >= MIN_EVIDENCE_SECRET_LEN
            && !WEAK_EVIDENCE_SECRETS.contains(&secret.as_str())
        {
            return secret;
        }
    }
    static PROCESS_SECRET: LazyLock<String> = LazyLock::new(|| {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .expect("OS RNG");
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    });
    PROCESS_SECRET.clone()
}

async fn compliance_evidence_pack(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    crate::dashboard::billing::require_min_tier(
        &state,
        &org,
        crate::dashboard::billing::Tier::Team,
    )?;
    let overview = state
        .storage
        .org_overview(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let reports = state
        .storage
        .org_aggregate(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let generated_at = chrono::Utc::now().to_rfc3339();
    let mut manifest = serde_json::json!({
        "org": org,
        "generated_at": generated_at,
        "overview": overview,
        "reports": reports,
    });
    let body = serde_json::to_vec(&manifest).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let secret = evidence_signing_secret()?;
    let signature = sign_evidence_pack(&body, &secret);
    manifest["signature"] = serde_json::json!(signature);
    manifest["signature_alg"] = serde_json::json!("hmac-sha256");
    Ok(Json(manifest))
}

async fn delete_repo(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, StatusCode> {
    check_auth(&state, &headers)?;
    require_admin(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .delete_repo(&org, &repo)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_report(
    State(state): State<AppState>,
    Path((repo, id)): Path<(String, i64)>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::ReportRow>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let reports = state
        .storage
        .list_reports(&org, &repo)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    reports
        .into_iter()
        .find(|r| r.id == id)
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn list_reports(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::ReportRow>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .list_reports(&org, &repo)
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
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .drift(&org, &repo, q.from, q.to)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

async fn workflow_template(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::WorkflowTemplate>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .workflow_template(&org, &repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn pr_template(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::PrTemplate>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .pr_template(&org, &repo)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

pub fn build_pr_remediation_body(repo: &str, current: usize, baseline: usize) -> String {
    let (new, delta) = container_baseline_diff(current, baseline);
    format!(
        "## Automated PQC Migration PR\\n\\nRepo: {}\\nFindings: {} (baseline {} , +{})\\nDelta: {}\\n\\nGenerated by pqc-guard bot.\\n",
        repo, current, baseline, new, delta
    )
}

async fn pr_remediation(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let reports = state
        .storage
        .list_reports(&org, &repo)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let latest = reports.first().ok_or(StatusCode::NOT_FOUND)?;
    let current = latest.report.findings.len();
    let baseline = reports.get(1).map(|r| r.report.findings.len()).unwrap_or(0);
    let branch = format!("pqc-bot/{}-remediation", repo);
    let body = build_pr_remediation_body(&repo, current, baseline);
    Ok(Json(serde_json::json!({
        "branch": branch,
        "title": format!("pqc-guard: remediate quantum-vulnerable crypto in {}", repo),
        "body": body,
        "current_findings": current,
        "baseline_findings": baseline,
    })))
}

/// Automated PR remediation: actually create a branch, commit remediated files,
/// and open a pull request on GitHub. Degrades to a 503 when no GitHub token is
/// configured (fail-closed, no preview).
async fn pr_remediation_create(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&state, &headers)?;
    // Repository writes (branches, commits, pull requests) require a tenant
    // admin; viewers must never be able to trigger writes with the service token.
    require_admin(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());

    // Automated PR remediation is an Enterprise-tier feature.
    billing::require_min_tier(&state, &org, billing::Tier::Enterprise)?;

    // Fail closed: GitHub credentials are required to open a real PR.
    let token = state
        .github_token
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let base_url = state
        .github_base_url
        .clone()
        .unwrap_or_else(|| "https://api.github.com".to_string());

    let reports = state
        .storage
        .list_reports(&org, &repo)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let latest = reports.first().ok_or(StatusCode::NOT_FOUND)?;
    let current = latest.report.findings.len();
    let baseline = reports.get(1).map(|r| r.report.findings.len()).unwrap_or(0);

    let client = github::GitHubClient::new(&base_url, &token, &org, &repo)
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let branch = format!("pqc-bot/{}-remediation", repo);

    // Create the remediation branch from the default branch (`main`).
    client
        .create_branch(&branch, "main")
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    // Remediate each affected file found in the latest scan.
    let items = state
        .storage
        .remediation_plan(&org, &repo)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    for item in &items {
        let language = remediation::language_of(&item.file_path);
        let (content, _sha) = match client.get_file(&item.file_path, &branch).await {
            Ok(c) => c,
            // A file we cannot read cannot be remediated; skip it.
            Err(_) => continue,
        };
        let Some(transformed) = remediation::apply_remediation(
            language,
            &content,
            &item.primitive,
            &item.nist_replacement,
            &item.recommended_crate_or_pkg,
        ) else {
            continue;
        };
        client
            .commit_file(&item.file_path, &transformed.content, &branch, None)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
    }

    let title = format!("pqc-guard: remediate quantum-vulnerable crypto in {}", repo);
    let mut body = build_pr_remediation_body(&repo, current, baseline);
    if !items.is_empty() {
        body.push_str("\n## Files remediated\n");
        for it in &items {
            body.push_str(&format!(
                "- {}: {} → {}\n",
                it.file_path, it.primitive, it.nist_replacement
            ));
        }
    }
    body.push_str("\n---\nGenerated by the pqc-guard automated remediation bot.\n");

    let pr = client
        .create_pull_request(&title, &body, &branch, "main")
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    Ok(Json(serde_json::json!({
        "html_url": pr.html_url,
        "number": pr.number,
        "branch": branch,
        "title": title,
        "body": body,
        "current_findings": current,
        "baseline_findings": baseline,
    })))
}

async fn repo_summary(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::PrimitiveCount>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .primitive_counts(&org, &repo)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

async fn repo_findings(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<FindingsQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::FindingHit>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    let all = state
        .storage
        .search_findings(&org, &q.q.clone().unwrap_or_default())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let filtered: Vec<_> = all.into_iter().filter(|f| f.repo == repo).collect();
    Ok(Json(filtered))
}

async fn remediation_plan(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::RemediationItem>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .remediation_plan(&org, &repo)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

async fn timeline(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::TimelinePoint>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?
        .or(q.org)
        .unwrap_or_else(|| "default".to_string());
    state
        .storage
        .timeline(&org, &repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn ingest_batch(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<BatchIngestBody>,
) -> Result<StatusCode, StatusCode> {
    check_auth(&state, &headers)?;
    require_admin(&state, &headers)?;
    let auth_org = authenticated_org(&state, &headers)?;
    for r in body.reports {
        let org = auth_org
            .as_deref()
            .or(r.org.as_deref())
            .unwrap_or("default");
        let _ =
            state
                .storage
                .insert_report(org, &r.repo, &r.commit, r.branch.as_deref(), &r.report);
    }
    Ok(StatusCode::CREATED)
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
    require_admin(&state, &headers)?;
    let auth_org = authenticated_org(&state, &headers)?;
    let org = auth_org
        .as_deref()
        .or(body.org.as_deref())
        .unwrap_or("default");
    // Tier enforcement: check repo count against tier limit.
    let tier_str = state
        .storage
        .get_org_tier(org)
        .unwrap_or_else(|_| "community".to_string());
    let tier = crate::dashboard::billing::Tier::from_str_value(&tier_str);
    let repos = state.storage.list_repos(org).unwrap_or_default();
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
        if let Ok(drift) = state.storage.drift(org, &body.repo, None, None) {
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
                "{} org={} repo={} commit={} status={}",
                chrono::Utc::now().to_rfc3339(),
                org,
                body.repo,
                body.commit,
                StatusCode::CREATED
            );
        }
    }
    Ok(StatusCode::CREATED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(token: Option<&str>, auth_required: bool) -> AppState {
        AppState {
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            token: token.map(str::to_string),
            auth_required,
            tenants: Arc::new(std::collections::HashMap::new()),
            tenant_roles: Arc::new(std::collections::HashMap::new()),
            secure_cookies: false,
            sso_states: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            webhook_url: None,
            audit_log: None,
            github_token: None,
            github_base_url: None,
            rate: Arc::new(std::sync::Mutex::new((0, std::time::Instant::now()))),
        }
    }

    fn bearer(value: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {value}").parse().unwrap(),
        );
        h
    }

    #[test]
    fn loopback_dev_without_auth_is_allowed() {
        assert!(check_auth(&state(None, false), &axum::http::HeaderMap::new()).is_ok());
    }

    #[test]
    fn missing_token_fails_closed() {
        assert_eq!(
            check_auth(&state(None, true), &axum::http::HeaderMap::new()).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn empty_token_fails_closed() {
        assert_eq!(
            check_auth(&state(Some(""), true), &axum::http::HeaderMap::new()).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn missing_malformed_and_invalid_credentials_are_rejected() {
        let s = state(Some("secret"), true);
        assert!(check_auth(&s, &axum::http::HeaderMap::new()).is_err());
        let mut malformed = axum::http::HeaderMap::new();
        malformed.insert(axum::http::header::AUTHORIZATION, "secret".parse().unwrap());
        assert!(check_auth(&s, &malformed).is_err());
        assert!(check_auth(&s, &bearer("wrong")).is_err());
    }

    #[test]
    fn valid_bearer_token_is_accepted() {
        assert!(check_auth(&state(Some("secret"), true), &bearer("secret")).is_ok());
    }

    #[test]
    fn tier_enforcement_blocks_community_org() {
        let st = state(None, false);
        st.storage.set_org_tier("acme", "community").unwrap();
        let res = crate::dashboard::billing::require_min_tier(
            &st,
            "acme",
            crate::dashboard::billing::Tier::Team,
        );
        assert_eq!(res, Err(axum::http::StatusCode::FORBIDDEN));
        st.storage.set_org_tier("acme", "team").unwrap();
        assert!(
            crate::dashboard::billing::require_min_tier(
                &st,
                "acme",
                crate::dashboard::billing::Tier::Team
            )
            .is_ok()
        );
    }

    #[test]
    fn evidence_pack_signature_verifies() {
        let body = b"{\"org\":\"acme\"}";
        let sig = sign_evidence_pack(body, "secret");
        // recompute
        use ring::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"secret");
        let expected = hmac::sign(&key, body)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(sig, expected);
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn build_pr_remediation_body_includes_counts() {
        let body = build_pr_remediation_body("myrepo", 5, 2);
        assert!(body.contains("myrepo"));
        assert!(body.contains("Findings: 5"));
        assert!(body.contains("baseline 2"));
    }

    #[test]
    fn container_baseline_diff_computes_delta() {
        assert_eq!(container_baseline_diff(5, 2), (3, 3));
        assert_eq!(container_baseline_diff(2, 5), (0, -3));
        assert_eq!(container_baseline_diff(4, 4), (0, 0));
    }

    fn tenant_state() -> AppState {
        let mut s = state(Some("global"), true);
        let mut map = std::collections::HashMap::new();
        map.insert("tok-a".to_string(), "tenant-a".to_string());
        map.insert("tok-b".to_string(), "tenant-b".to_string());
        s.tenants = Arc::new(map);
        s
    }

    #[test]
    fn tenant_is_derived_from_token() {
        let s = tenant_state();
        assert_eq!(
            authenticated_org(&s, &bearer("tok-a")).unwrap(),
            Some("tenant-a".to_string())
        );
        assert_eq!(
            authenticated_org(&s, &bearer("tok-b")).unwrap(),
            Some("tenant-b".to_string())
        );
    }

    #[test]
    fn unknown_tenant_token_is_rejected() {
        let s = tenant_state();
        assert_eq!(
            authenticated_org(&s, &bearer("nope")).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    fn sample_report() -> ScanReport {
        serde_json::from_value(serde_json::json!({
            "root": ".",
            "files_scanned": 1,
            "files_skipped": 0,
            "findings": [],
            "warnings": [],
            "counts": {"total": 0, "critical": 0, "moderate": 0, "by_language": {}}
        }))
        .unwrap()
    }

    async fn status_of(app: Router, method: &str, uri: &str, bearer: Option<&str>) -> StatusCode {
        use tower::ServiceExt;
        let mut builder = axum::http::Request::builder().method(method).uri(uri);
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = builder.body(axum::body::Body::empty()).unwrap();
        app.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn every_protected_route_rejects_missing_credentials() {
        let app = router(state(Some("secret"), true));
        for (method, path) in [
            ("GET", "/api/repos"),
            ("GET", "/api/repos/demo/reports"),
            ("GET", "/api/repos/demo/drift"),
            ("GET", "/api/repos/demo/timeline"),
            ("POST", "/api/reports"),
            ("POST", "/api/billing/checkout"),
            ("GET", "/api/billing/tier/acme"),
            ("POST", "/api/paystack/initialize"),
            ("GET", "/api/paystack/verify/ref"),
            ("POST", "/api/sso/configure"),
        ] {
            assert_eq!(
                status_of(app.clone(), method, path, None).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path} must fail closed"
            );
        }
        assert_eq!(
            status_of(app.clone(), "GET", "/", None).await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            status_of(app.clone(), "GET", HEALTH_PATH, None).await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(app.clone(), "GET", "/api/repos", Some("secret")).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn webhook_without_valid_signature_is_rejected() {
        let app = router(state(Some("secret"), true));
        // No signature header: rejected whether or not a signing secret is configured.
        let status = status_of(app, "POST", "/api/paystack/webhook", None).await;
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::SERVICE_UNAVAILABLE,
            "unexpected webhook status: {status}"
        );
    }

    async fn insert_tenant_report(app: &AppState, org: &str, repo: &str, commit: &str) {
        app.storage
            .insert_report(org, repo, commit, Some("main"), &sample_report())
            .unwrap();
    }

    #[tokio::test]
    async fn tenant_routes_ignore_request_supplied_org_and_isolate_data() {
        let mut app_state = state(Some("admin"), true);
        let mut tenants = std::collections::HashMap::new();
        tenants.insert("tok-a".to_string(), "tenant-a".to_string());
        tenants.insert("tok-b".to_string(), "tenant-b".to_string());
        app_state.tenants = Arc::new(tenants);
        insert_tenant_report(&app_state, "tenant-a", "shared", "a1").await;
        insert_tenant_report(&app_state, "tenant-b", "shared", "b1").await;
        let app = router(app_state);

        use tower::ServiceExt;
        let request = axum::http::Request::builder()
            .uri("/api/repos?org=tenant-b")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let repos: Vec<crate::dashboard::RepoSummary> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].org, "tenant-a");
        assert_eq!(repos[0].report_count, 1);
    }

    #[tokio::test]
    async fn pr_remediation_create_requires_enterprise_tier() {
        let app_state = state(Some("global"), true);
        app_state.storage.set_org_tier("acme", "team").unwrap();
        insert_tenant_report(&app_state, "acme", "svc", "a1").await;
        let app = router(app_state);

        let status = status_of(
            app,
            "POST",
            "/api/repos/svc/pr-remediation?org=acme",
            Some("global"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "team tier must not open remediation PRs"
        );
    }

    #[tokio::test]
    async fn pr_remediation_create_allows_enterprise_tier() {
        let app_state = state(Some("global"), true);
        app_state
            .storage
            .set_org_tier("acme", "enterprise")
            .unwrap();
        insert_tenant_report(&app_state, "acme", "svc", "a1").await;
        let app = router(app_state);

        // Enterprise tier passes; without a GitHub token it degrades to 503.
        let status = status_of(
            app,
            "POST",
            "/api/repos/svc/pr-remediation?org=acme",
            Some("global"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "enterprise tier without github token degrades to 503"
        );
    }

    #[tokio::test]
    async fn tenant_token_cannot_configure_another_org() {
        let mut app_state = state(Some("admin"), true);
        let mut tenants = std::collections::HashMap::new();
        tenants.insert("tok-a".to_string(), "tenant-a".to_string());
        app_state.tenants = Arc::new(tenants);
        let app = router(app_state);

        use tower::ServiceExt;
        let body = serde_json::json!({
            "org": "tenant-b",
            "provider": "oidc",
            "issuer": "https://idp.example",
            "client_id": "id",
            "client_secret": "secret",
            "redirect_uri": "https://app.example/cb",
            "scopes": "openid email"
        })
        .to_string();
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/sso/configure")
            .header(header::AUTHORIZATION, "Bearer tok-a")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

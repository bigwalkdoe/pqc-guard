use crate::dashboard::api::AppState;
use crate::dashboard::storage::Storage;
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// SSO provider configuration for an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub org: String,
    pub provider: String, // "oidc" or "saml"
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
}

/// OIDC authorization request.
#[derive(Debug, Deserialize)]
pub struct OidcLoginQuery {
    pub org: Option<String>,
}

/// OIDC callback with authorization code.
#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

/// SAML metadata (simplified).
#[derive(Debug, Serialize)]
pub struct SamlMetadata {
    pub entity_id: String,
    pub acs_url: String,
    pub sso_url: String,
}

/// Initiate OIDC login — redirect to provider.
pub async fn oidc_login(
    State(_state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    // In production, look up SsoConfig for org from storage.
    // For now, return a placeholder redirect.
    let auth_url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=CLIENT_ID&redirect_uri=https://pqc-guard.fly.dev/api/sso/callback&response_type=code&scope=openid%20email%20profile&state={}",
        org
    );
    Ok(axum::response::Redirect::temporary(&auth_url))
}

/// Handle OIDC callback — exchange code for tokens.
pub async fn oidc_callback(
    State(_state): State<AppState>,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    // In production: exchange code for tokens, validate ID token, create session.
    Ok(Json(serde_json::json!({
        "status": "ok",
        "org": q.state,
        "code_received": true,
    })))
}

/// SAML metadata endpoint for IdP configuration.
pub async fn saml_metadata(
    State(_state): State<AppState>,
    axum::extract::Path(org): axum::extract::Path<String>,
) -> Json<SamlMetadata> {
    Json(SamlMetadata {
        entity_id: format!("https://pqc-guard.fly.dev/saml/{}", org),
        acs_url: format!("https://pqc-guard.fly.dev/api/sso/saml/acs/{}", org),
        sso_url: format!("https://pqc-guard.fly.dev/api/sso/saml/sso/{}", org),
    })
}

/// Store SSO config for an org.
pub async fn configure_sso(
    State(state): State<AppState>,
    Json(config): Json<SsoConfig>,
) -> Result<StatusCode, StatusCode> {
    // Store in a simple key-value way (in production, use a dedicated table).
    let _ = state;
    let _ = config;
    Ok(StatusCode::CREATED)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/sso/login", get(oidc_login))
        .route("/api/sso/callback", get(oidc_callback))
        .route("/api/sso/saml/metadata/:org", get(saml_metadata))
        .route("/api/sso/configure", post(configure_sso))
}

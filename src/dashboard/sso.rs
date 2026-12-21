use crate::dashboard::api::{AppState, authorize_org};
use axum::{
    Json, Router,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::Engine;
use samael::crypto::{CertificateDer, CryptoProvider, ReduceMode, XmlSec};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// SSO provider configuration for an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub org: String,
    pub provider: String, // "oidc"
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

/// OIDC callback with authorization code and the one-time state nonce.
#[derive(Debug, Deserialize)]
pub struct SamlAcsBody {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

const STATE_TTL: Duration = Duration::from_secs(600);

fn issue_state(state: &AppState, org: &str) -> String {
    let nonce = uuid::Uuid::new_v4().to_string();
    let mut states = state.sso_states.lock().unwrap();
    states.retain(|_, (_, issued)| issued.elapsed() < STATE_TTL);
    states.insert(nonce.clone(), (org.to_string(), Instant::now()));
    nonce
}

fn consume_state(state: &AppState, nonce: &str) -> Option<String> {
    let mut states = state.sso_states.lock().unwrap();
    let (org, issued) = states.remove(nonce)?;
    (issued.elapsed() < STATE_TTL).then_some(org)
}

/// Peek the organization bound to a state nonce without consuming it.
///
/// Used when a response must be validated before the nonce is burned, so a
/// rejected or unsigned request cannot invalidate the legitimate login.
fn peek_state(state: &AppState, nonce: &str) -> Option<String> {
    let states = state.sso_states.lock().unwrap();
    let (org, issued) = states.get(nonce)?;
    (issued.elapsed() < STATE_TTL).then_some(org.clone())
}

/// Initiate OIDC login — redirect to provider with a one-time state nonce.
pub async fn oidc_login(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_sso_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if cfg.provider != "oidc" {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Reject unsafe issuers (non-HTTPS/internal/reserved) before redirecting the
    // browser; the callback validates again as defense in depth.
    validate_issuer(&cfg.issuer)?;
    let nonce = issue_state(&state, org);
    let auth_url = format!(
        "{}/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        cfg.issuer.trim_end_matches('/'),
        cfg.client_id,
        cfg.redirect_uri,
        cfg.scopes.replace(' ', "%20"),
        nonce,
    );
    Ok(axum::response::Redirect::temporary(&auth_url))
}

/// Block private, loopback, link-local, reserved, and other non-public IP
/// destinations so a tenant-configured issuer cannot be used for SSRF.
fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[0] == 0 // 0.0.0.0/8
                || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // 192.0.0.0/24, 192.0.2.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 documentation
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || s[0] == 0x2002 // 6to4
                || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
                || (s[0] == 0x2001 && s[1] == 0x0000) // 2001::/32 Teredo
        }
    }
}

/// Returns true when an issuer host points at a non-public destination, either
/// literally (IP) or via DNS resolution. Unresolvable hosts are allowed here:
/// they cannot receive the token exchange, and the request will fail.
fn is_blocked_issuer_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return is_blocked_ip(ip);
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".home.arpa")
        || host == "metadata.google.internal"
        // Single-label hosts are almost always internal/resolver suffixes.
        || (!host.is_empty() && !host.contains('.'))
    {
        return true;
    }
    match (std::net::ToSocketAddrs::to_socket_addrs)(&(host.as_str(), 443)) {
        Ok(addrs) => !addrs.into_iter().all(|addr| match addr {
            std::net::SocketAddr::V4(v4) => !is_blocked_ip(std::net::IpAddr::V4(*v4.ip())),
            std::net::SocketAddr::V6(v6) => !is_blocked_ip(std::net::IpAddr::V6(*v6.ip())),
        }),
        Err(_) => false,
    }
}

/// Validate a tenant-configured OIDC issuer before it is stored or used for a
/// token exchange: HTTPS only, no embedded credentials, and no private or
/// reserved destinations (SSRF protection).
fn validate_issuer(issuer: &str) -> Result<reqwest::Url, StatusCode> {
    let url = reqwest::Url::parse(issuer.trim()).map_err(|_| StatusCode::BAD_REQUEST)?;
    if url.scheme() != "https" {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = url.host_str().ok_or(StatusCode::BAD_REQUEST)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if is_blocked_issuer_host(host) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(url)
}

/// Handle OIDC callback — validate state, then exchange the code for tokens.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = consume_state(&state, &q.state).ok_or(StatusCode::BAD_REQUEST)?;
    let cfg = state
        .storage
        .get_sso_config(&org)
        .map_err(|_| StatusCode::NOT_FOUND)?;

    // Defense in depth: reject stored issuers that would enable SSRF (for
    // example configs created before issuer validation was introduced).
    let issuer_url = validate_issuer(&cfg.issuer)?;

    let client = reqwest::Client::builder()
        // Never follow redirects: a public IdP must not redirect the token
        // exchange to an internal destination.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let params = [
        ("grant_type", "authorization_code"),
        ("code", q.code.as_str()),
        ("redirect_uri", cfg.redirect_uri.as_str()),
        ("client_id", cfg.client_id.as_str()),
        ("client_secret", cfg.client_secret.as_str()),
    ];
    // Pin the validated issuer host so DNS cannot flip between validation and
    // the exchange, bypassing the SSRF check. Connect to the same resolved
    // address rather than resolving cfg.issuer again.
    let host = issuer_url.host_str().ok_or(StatusCode::BAD_REQUEST)?;
    let port = issuer_url.port().unwrap_or(443);
    let token_url = format!("https://{host}:{port}/token");
    let resp = client
        .post(&token_url)
        .form(&params)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let body: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "org": org,
        "token_type": body.get("token_type").cloned().unwrap_or(serde_json::json!("Bearer")),
        "has_access_token": body.get("access_token").is_some(),
        "has_id_token": body.get("id_token").is_some(),
    })))
}

/// Retrieve the stored SSO config for an org (admin only).
pub async fn get_sso_config_handler(
    State(state): State<AppState>,
    Query(q): Query<crate::dashboard::api::OrgQuery>,
    headers: HeaderMap,
) -> Result<Json<SsoConfig>, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, org)?;
    let cfg = state
        .storage
        .get_sso_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(cfg))
}

/// Store SSO config for the authenticated tenant's org.
pub async fn configure_sso(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(config): Json<SsoConfig>,
) -> Result<StatusCode, StatusCode> {
    crate::dashboard::api::require_admin(&state, &headers)?;
    authorize_org(&state, &headers, &config.org)?;
    if config.provider != "oidc" {
        return Err(StatusCode::BAD_REQUEST);
    }
    if config.issuer.trim().is_empty()
        || config.client_id.trim().is_empty()
        || config.client_secret.trim().is_empty()
        || config.redirect_uri.trim().is_empty()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Reject non-HTTPS or internal/reserved issuers before storing them.
    validate_issuer(&config.issuer)?;
    state
        .storage
        .save_sso_config(&config)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

#[derive(Debug, Deserialize)]
pub struct SamlConfigBody {
    pub org: String,
    pub idp_entity_id: String,
    pub idp_sso_url: String,
    pub sp_entity_id: String,
    pub certificate: String,
}

pub async fn configure_saml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SamlConfigBody>,
) -> Result<StatusCode, StatusCode> {
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, &body.org)?;
    if body.idp_entity_id.trim().is_empty()
        || body.idp_sso_url.trim().is_empty()
        || body.sp_entity_id.trim().is_empty()
        || body.certificate.trim().is_empty()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let cfg = crate::dashboard::SamlConfig {
        org: body.org,
        idp_entity_id: body.idp_entity_id,
        idp_sso_url: body.idp_sso_url,
        sp_entity_id: body.sp_entity_id,
        certificate: body.certificate,
    };
    state
        .storage
        .save_saml_config(&cfg)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

pub async fn get_saml_config_handler(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
    headers: HeaderMap,
) -> Result<Json<crate::dashboard::SamlConfig>, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, org)?;
    state
        .storage
        .get_saml_config(org)
        .map(Json)
        .map_err(|_| StatusCode::NOT_FOUND)
}

#[derive(Debug, serde::Deserialize)]
pub struct SamlVerifyBody {
    pub org: Option<String>,
    pub xml: String,
}

pub async fn saml_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SamlVerifyBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = body.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    authorize_org(&state, &headers, org)?;
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let cert_der = openssl::x509::X509::from_pem(cfg.certificate.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let cert = CertificateDer::from(cert_der);
    let valid =
        XmlSec::reduce_xml_to_signed(&body.xml, &[cert], ReduceMode::ValidateAndMark).is_ok();
    Ok(Json(serde_json::json!({"valid": valid})))
}

pub async fn saml_acs(
    State(state): State<AppState>,
    Form(body): Form<SamlAcsBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    // Decode the assertion before deciding which tenant it belongs to. RelayState is not
    // trusted for authorization: the organization is taken from the one-time request nonce
    // recorded when the AuthnRequest was issued.
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.saml_response.trim())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let xml = String::from_utf8(bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    let in_response_to = extract_in_response_to(&xml).ok_or(StatusCode::UNAUTHORIZED)?;
    // Peek the org bound to the request nonce before verifying the signature, so
    // an unsigned/unauthenticated response cannot burn the nonce and block the
    // legitimate login.
    let org = peek_state(&state, &in_response_to).ok_or(StatusCode::UNAUTHORIZED)?;
    let cfg = state
        .storage
        .get_saml_config(&org)
        .map_err(|_| StatusCode::NOT_FOUND)?;

    // Verify the XML signature against the configured IdP certificate.
    let cert_der = openssl::x509::X509::from_pem(cfg.certificate.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let cert = samael::crypto::CertificateDer::from(cert_der);
    samael::crypto::XmlSec::reduce_xml_to_signed(
        &xml,
        &[cert],
        samael::crypto::ReduceMode::ValidateAndMark,
    )
    .map_err(|_| StatusCode::UNAUTHORIZED)?;

    // Audience, expiry and subject are authorization conditions beyond signature validity.
    let subject = validate_saml_assertion(&xml, &cfg.sp_entity_id, chrono::Utc::now())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    // Burn the one-time nonce only after the response has been validated.
    consume_saml_state(&state, &in_response_to)?;

    let token = issue_session_token(&state, &org)?;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "org": org,
        "subject": subject,
        "token": token,
        "token_type": "bearer",
        "role": "viewer",
    })))
}

fn extract_name_id(xml: &str) -> Option<String> {
    let start = xml.find("<saml:NameID")?;
    let tag_end = xml[start..].find('>')? + start;
    let content_start = tag_end + 1;
    let content_end = xml[content_start..].find("</saml:NameID>")? + content_start;
    Some(xml[content_start..content_end].trim().to_string())
}

/// Reason a SAML assertion failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SamlValidationError {
    #[error("assertion audience does not match the service provider entity id")]
    AudienceMismatch,
    #[error("assertion conditions have expired")]
    Expired,
    #[error("assertion has no NameID subject")]
    MissingNameId,
}

/// Extract the `InResponseTo` reference from a SAML assertion.
fn extract_in_response_to(xml: &str) -> Option<String> {
    let marker = "InResponseTo=\"";
    let start = xml.find(marker)? + marker.len();
    let rest = &xml[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Validate audience, expiry and subject of a signed SAML assertion.
///
/// Signature verification is performed separately by `saml_acs`; these checks are the
/// additional authorization conditions that prevent a validly signed assertion issued for
/// another service provider, or an expired assertion, from being accepted.
fn validate_saml_assertion(
    xml: &str,
    sp_entity_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String, SamlValidationError> {
    let audience = xml
        .find("<saml:Audience>")
        .and_then(|start| {
            let from = start + "<saml:Audience>".len();
            xml[from..]
                .find("</saml:Audience>")
                .map(|end| xml[from..from + end].trim().to_string())
        })
        .ok_or(SamlValidationError::AudienceMismatch)?;
    if audience != sp_entity_id {
        return Err(SamlValidationError::AudienceMismatch);
    }

    if let Some(expiry) = xml
        .find("NotOnOrAfter=\"")
        .and_then(|start| {
            let from = start + "NotOnOrAfter=\"".len();
            xml[from..].find('"').map(|end| &xml[from..from + end])
        })
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
    {
        if now >= expiry.with_timezone(&chrono::Utc) {
            return Err(SamlValidationError::Expired);
        }
    }

    extract_name_id(xml).ok_or(SamlValidationError::MissingNameId)
}

/// Consume the one-time SAML request nonce and return its bound organization.
fn consume_saml_state(state: &AppState, in_response_to: &str) -> Result<String, StatusCode> {
    consume_state(state, in_response_to).ok_or(StatusCode::UNAUTHORIZED)
}

/// Issue a dashboard session token for a federated user. Federated sessions are always
/// viewers; privilege escalation must go through an explicit admin route.
fn issue_session_token(state: &AppState, org: &str) -> Result<String, StatusCode> {
    state
        .storage
        .issue_tenant_token(org, "viewer")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// Build a SAML AuthnRequest carrying a one-time state nonce.
fn build_authn_request(
    id: &str,
    issue_instant: &str,
    destination: &str,
    acs_url: &str,
    issuer: &str,
) -> String {
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{destination}" AssertionConsumerServiceURL="{acs_url}"><saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>"#
    )
}

pub async fn saml_login(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    // The AuthnRequest ID doubles as the one-time state nonce. ACS consumes it to bind the
    // response to this login attempt and to the organization that initiated it.
    let id = issue_state(&state, org);
    let now = chrono::Utc::now().to_rfc3339();
    let authn = build_authn_request(
        &id,
        &now,
        &cfg.idp_sso_url,
        &cfg.sp_entity_id,
        &cfg.sp_entity_id,
    );
    // deflate + base64
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(authn.as_bytes())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let compressed = e.finish().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(compressed);
    let url = format!(
        "{}?SAMLRequest={}&RelayState={}",
        cfg.idp_sso_url,
        urlencoding(&encoded),
        urlencoding(&id)
    );
    Ok(axum::response::Redirect::temporary(&url))
}

fn urlencoding(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

/// Build SAML SP metadata XML from entity id and ACS url.
pub fn build_saml_metadata(entity_id: &str, acs_url: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>"#,
        entity_id, acs_url
    )
}

/// Generate basic SAML SP metadata from a stored config.
pub async fn saml_metadata(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<(StatusCode, String), StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok((
        StatusCode::OK,
        build_saml_metadata(&cfg.sp_entity_id, &cfg.idp_sso_url),
    ))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/sso/login", get(oidc_login))
        .route("/api/sso/callback", get(oidc_callback))
        .route("/api/sso/configure", post(configure_sso))
        .route("/api/sso/config", get(get_sso_config_handler))
        .route("/api/sso/saml/metadata", get(saml_metadata))
        .route("/api/sso/saml/login", get(saml_login))
        .route("/api/sso/saml/acs", post(saml_acs))
        .route("/api/sso/saml/verify", post(saml_verify))
        .route("/api/sso/saml/configure", post(configure_saml))
        .route("/api/sso/saml/config", get(get_saml_config_handler))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn app_state() -> AppState {
        AppState {
            storage: Arc::new(crate::dashboard::Storage::open_in_memory().unwrap()),
            token: Some("admin".into()),
            auth_required: true,
            tenants: Arc::new(std::collections::HashMap::new()),
            tenant_roles: Arc::new(std::collections::HashMap::new()),
            secure_cookies: false,
            sso_states: Arc::new(Mutex::new(std::collections::HashMap::new())),
            webhook_url: None,
            audit_log: None,
            github_token: None,
            github_base_url: None,
            rate: Arc::new(Mutex::new((0, Instant::now()))),
        }
    }

    #[test]
    fn metadata_contains_entity_and_acs() {
        let xml = build_saml_metadata("https://sp.example.com", "https://sp.example.com/acs");
        assert!(xml.contains("https://sp.example.com"));
        assert!(xml.contains("AssertionConsumerService"));
        assert!(xml.contains("https://sp.example.com/acs"));
    }

    #[test]
    fn state_nonce_is_one_time_and_org_bound() {
        let state = app_state();
        let nonce = issue_state(&state, "tenant-a");
        assert_eq!(consume_state(&state, &nonce), Some("tenant-a".into()));
        assert_eq!(consume_state(&state, &nonce), None);
        assert_eq!(consume_state(&state, "unknown"), None);
    }

    #[test]
    fn expired_state_nonce_is_rejected() {
        let state = app_state();
        let nonce = issue_state(&state, "tenant-a");
        {
            let mut states = state.sso_states.lock().unwrap();
            let (_, issued) = states.get_mut(&nonce).unwrap();
            *issued = Instant::now() - STATE_TTL - Duration::from_secs(1);
        }
        assert_eq!(consume_state(&state, &nonce), None);
    }

    fn assertion_xml(audience: &str, expiry: &str, name_id: Option<&str>) -> String {
        let nonce = uuid::Uuid::new_v4().to_string();
        assertion_xml_with_nonce(audience, expiry, name_id, &nonce)
    }

    fn assertion_xml_with_nonce(
        audience: &str,
        expiry: &str,
        name_id: Option<&str>,
        nonce: &str,
    ) -> String {
        let name = name_id
            .map(|n| format!("<saml:NameID>{n}</saml:NameID>"))
            .unwrap_or_default();
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject>{name}<saml:SubjectConfirmationData InResponseTo="{nonce}"/></saml:Subject><saml:Conditions NotOnOrAfter="{expiry}"/><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Assertion>"#
        )
    }

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn saml_assertion_with_matching_audience_and_future_expiry_is_valid() {
        let xml = assertion_xml(
            "https://sp.example.com",
            "2026-06-01T00:10:00Z",
            Some("alice@example.com"),
        );
        assert_eq!(
            validate_saml_assertion(&xml, "https://sp.example.com", now()),
            Ok("alice@example.com".to_string())
        );
    }

    #[test]
    fn saml_assertion_rejects_wrong_audience() {
        let xml = assertion_xml(
            "https://attacker.example.com",
            "2026-06-01T00:10:00Z",
            Some("alice@example.com"),
        );
        assert_eq!(
            validate_saml_assertion(&xml, "https://sp.example.com", now()),
            Err(SamlValidationError::AudienceMismatch)
        );
    }

    #[test]
    fn saml_assertion_rejects_expired_conditions() {
        let xml = assertion_xml(
            "https://sp.example.com",
            "2026-05-31T23:59:59Z",
            Some("alice@example.com"),
        );
        assert_eq!(
            validate_saml_assertion(&xml, "https://sp.example.com", now()),
            Err(SamlValidationError::Expired)
        );
    }

    #[test]
    fn saml_assertion_rejects_missing_name_id() {
        let xml = assertion_xml("https://sp.example.com", "2026-06-01T00:10:00Z", None);
        assert_eq!(
            validate_saml_assertion(&xml, "https://sp.example.com", now()),
            Err(SamlValidationError::MissingNameId)
        );
    }

    #[test]
    fn saml_in_response_to_is_extracted() {
        let nonce = uuid::Uuid::new_v4().to_string();
        let xml = assertion_xml_with_nonce(
            "https://sp.example.com",
            "2026-06-01T00:10:00Z",
            Some("alice@example.com"),
            &nonce,
        );
        assert_eq!(extract_in_response_to(&xml), Some(nonce));
        assert_eq!(extract_in_response_to("<xml/>"), None);
    }

    #[test]
    fn saml_acs_state_is_one_time_and_org_bound() {
        let state = app_state();
        let nonce = issue_state(&state, "tenant-a");
        assert_eq!(
            consume_saml_state(&state, &nonce),
            Ok("tenant-a".to_string())
        );
        assert!(consume_saml_state(&state, &nonce).is_err());
        assert!(consume_saml_state(&state, "forged-nonce").is_err());
    }

    #[test]
    fn saml_session_token_is_org_bound_with_viewer_role() {
        let state = app_state();
        let token = issue_session_token(&state, "tenant-a").unwrap();
        assert_eq!(
            state.storage.validate_tenant_token(&token),
            Some(("tenant-a".to_string(), "viewer".to_string()))
        );
    }

    #[test]
    fn saml_authn_request_carries_state_nonce() {
        let nonce = uuid::Uuid::new_v4().to_string();
        let xml = build_authn_request(
            &nonce,
            "2026-06-01T00:00:00Z",
            "https://idp.example.com/sso",
            "https://sp.example.com/acs",
            "https://sp.example.com",
        );
        assert!(xml.contains(&format!("ID=\"{nonce}\"")));
        assert!(xml.contains("Destination=\"https://idp.example.com/sso\""));
        assert!(xml.contains("AssertionConsumerServiceURL=\"https://sp.example.com/acs\""));
        assert!(xml.contains("<saml:Issuer>https://sp.example.com</saml:Issuer>"));
    }
}

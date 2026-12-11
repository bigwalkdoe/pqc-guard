use crate::dashboard::api::AppState;
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

/// Paystack checkout request.
#[derive(Debug, Deserialize)]
pub struct PaystackCheckoutRequest {
    pub org: String,
    pub tier: String,
    pub email: String,
    pub callback_url: String,
}

/// Paystack checkout response.
#[derive(Debug, Serialize)]
pub struct PaystackCheckoutResponse {
    pub authorization_url: String,
    pub access_code: String,
    pub reference: String,
}

/// Initialize a Paystack transaction.
pub async fn initialize_transaction(
    State(_state): State<AppState>,
    Json(req): Json<PaystackCheckoutRequest>,
) -> Result<Json<PaystackCheckoutResponse>, StatusCode> {
    let paystack_key =
        std::env::var("PAYSTACK_SECRET_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let amount = match req.tier.as_str() {
        "team" => 4900 * 100, // $49 in kobo (Paystack uses smallest currency unit)
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "email": req.email,
        "amount": amount,
        "callback_url": req.callback_url,
        "metadata": {
            "org": req.org,
            "tier": req.tier,
        }
    });

    let resp = client
        .post("https://api.paystack.co/transaction/initialize")
        .header("Authorization", format!("Bearer {}", paystack_key))
        .json(&body)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    let data: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let auth_url = data["data"]["authorization_url"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();
    let access_code = data["data"]["access_code"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();
    let reference = data["data"]["reference"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();

    Ok(Json(PaystackCheckoutResponse {
        authorization_url: auth_url,
        access_code,
        reference,
    }))
}

/// Verify a Paystack transaction.
pub async fn verify_transaction(
    State(state): State<AppState>,
    axum::extract::Path(reference): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let paystack_key =
        std::env::var("PAYSTACK_SECRET_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "https://api.paystack.co/transaction/verify/{}",
            reference
        ))
        .header("Authorization", format!("Bearer {}", paystack_key))
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    let data: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;

    // If payment successful, upgrade org
    if data["data"]["status"].as_str() == Some("success") {
        let org = data["data"]["metadata"]["org"]
            .as_str()
            .unwrap_or("default");
        let tier = data["data"]["metadata"]["tier"]
            .as_str()
            .unwrap_or("community");
        let _ = state.storage.set_org_tier(org, tier);
    }

    Ok(Json(data))
}

/// Paystack webhook handler.
pub async fn handle_webhook(State(state): State<AppState>, body: String) -> StatusCode {
    let event: serde_json::Value = match serde_json::from_str(&body) {
        Ok(e) => e,
        Err(_) => return StatusCode::BAD_REQUEST,
    };

    let event_type = event["event"].as_str().unwrap_or("");
    match event_type {
        "charge.success" => {
            let data = &event["data"];
            let org = data["metadata"]["org"].as_str().unwrap_or("default");
            let tier = data["metadata"]["tier"].as_str().unwrap_or("community");
            let _ = state.storage.set_org_tier(org, tier);
        }
        _ => {}
    }
    StatusCode::OK
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/paystack/initialize", post(initialize_transaction))
        .route("/api/paystack/verify/:reference", get(verify_transaction))
        .route("/api/paystack/webhook", post(handle_webhook))
}

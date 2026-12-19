//! PSP webhook receiver — signed callbacks that settle/fail a payment.
//!
//! The request body is signed with HMAC-SHA256 under a shared secret
//! (`PSP_WEBHOOK_SECRET`, with a development fallback). The signature is sent
//! in the `X-Signature` header (hex-encoded) and verified in constant time.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

use crate::AppState;

pub async fn webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let signature = headers
        .get("x-signature")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !verify_hmac(&webhook_secret(), &body, signature) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid signature" })),
        )
            .into_response();
    }

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid JSON" })),
            )
                .into_response();
        }
    };
    let Some(payment_id) = payload
        .get("payment_id")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "payment_id is required" })),
        )
            .into_response();
    };
    let status = payload.get("status").and_then(Value::as_str).unwrap_or("");
    let provider_ref = payload
        .get("provider_ref")
        .and_then(Value::as_str)
        .map(str::to_string);

    match state.with(|app| app.apply_webhook(payment_id, status, provider_ref)) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(msg) => (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response(),
    }
}

fn webhook_secret() -> String {
    std::env::var("PSP_WEBHOOK_SECRET").unwrap_or_else(|_| {
        tracing::warn!("PSP_WEBHOOK_SECRET not set; using a development webhook secret");
        "egov-dev-webhook-secret-change-me".to_string()
    })
}

fn verify_hmac(secret: &str, body: &[u8], signature_hex: &str) -> bool {
    let Ok(expected) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

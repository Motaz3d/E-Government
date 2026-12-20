//! Request/response envelope: every interaction with the platform is a request
//! answered by a response, both carrying the same correlation id.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::identity::IdentityId;

pub type RequestId = Uuid;

/// A unit of work submitted by an actor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: RequestId,
    pub actor: IdentityId,
    /// Action name, e.g. `identity.register` or `identity.get`.
    pub action: String,
    pub payload: Value,
    pub issued_at: DateTime<Utc>,
}

impl RequestEnvelope {
    pub fn new(actor: IdentityId, action: impl Into<String>, payload: Value) -> Self {
        Self {
            id: Uuid::new_v4(),
            actor,
            action: action.into(),
            payload,
            issued_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Rejected,
    NotFound,
    Unauthorized,
    Forbidden,
    Error,
}

/// The answer to a [`RequestEnvelope`], correlated by `request_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub request_id: RequestId,
    pub status: Status,
    pub payload: Value,
    pub answered_at: DateTime<Utc>,
}

impl ResponseEnvelope {
    pub fn ok(request: &RequestEnvelope, payload: Value) -> Self {
        Self::new(request.id, Status::Ok, payload)
    }

    pub fn rejected(request: &RequestEnvelope, reason: impl Into<String>) -> Self {
        Self::new(
            request.id,
            Status::Rejected,
            serde_json::json!({ "reason": reason.into() }),
        )
    }

    pub fn not_found(request: &RequestEnvelope, reason: impl Into<String>) -> Self {
        Self::new(
            request.id,
            Status::NotFound,
            serde_json::json!({ "reason": reason.into() }),
        )
    }

    pub fn unauthorized(request: &RequestEnvelope) -> Self {
        Self::new(
            request.id,
            Status::Unauthorized,
            serde_json::json!({ "reason": "a valid session is required for this action" }),
        )
    }

    /// The session is valid but the operator's role is not allowed to perform
    /// the action.
    pub fn forbidden(request: &RequestEnvelope, reason: impl Into<String>) -> Self {
        Self::new(
            request.id,
            Status::Forbidden,
            serde_json::json!({ "reason": reason.into() }),
        )
    }

    fn new(request_id: RequestId, status: Status, payload: Value) -> Self {
        Self {
            request_id,
            status,
            payload,
            answered_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_correlates_with_request() {
        let actor = IdentityId::derive("LU-1990-0001");
        let request = RequestEnvelope::new(actor, "identity.get", serde_json::json!({}));
        let response = ResponseEnvelope::ok(&request, serde_json::json!({ "found": true }));
        assert_eq!(response.request_id, request.id);
        assert_eq!(response.status, Status::Ok);
    }

    #[test]
    fn envelope_round_trips_through_json() {
        let actor = IdentityId::derive("LU-1990-0001");
        let request = RequestEnvelope::new(actor, "identity.get", serde_json::json!({ "id": "x" }));
        let json = serde_json::to_string(&request).unwrap();
        let back: RequestEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, request);
    }

    #[test]
    fn unauthorized_status_serializes() {
        let actor = IdentityId::derive("LU-1990-0001");
        let request = RequestEnvelope::new(actor, "identity.register", serde_json::json!({}));
        let response = ResponseEnvelope::unauthorized(&request);
        assert_eq!(response.status, Status::Unauthorized);
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"status\":\"unauthorized\""));
    }
}

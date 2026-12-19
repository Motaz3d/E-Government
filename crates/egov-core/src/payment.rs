//! Payments — event-sourced, with a pluggable PSP adapter (POC).
//!
//! Payment state is projected from the signed event log
//! (`payment.initiated → authorized → settled`, with `failed`/`refunded`).
//! A [`PaymentProvider`] abstracts the PSP; a mock provider is the default,
//! to be replaced by SEPA Instant / PSD2 adapters.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Initiated,
    Authorized,
    Settled,
    Failed,
    Refunded,
}

impl PaymentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initiated => "initiated",
            Self::Authorized => "authorized",
            Self::Settled => "settled",
            Self::Failed => "failed",
            Self::Refunded => "refunded",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "initiated" => Some(Self::Initiated),
            "authorized" => Some(Self::Authorized),
            "settled" => Some(Self::Settled),
            "failed" => Some(Self::Failed),
            "refunded" => Some(Self::Refunded),
            _ => None,
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Initiated, Self::Authorized)
                | (Self::Initiated, Self::Failed)
                | (Self::Authorized, Self::Settled)
                | (Self::Authorized, Self::Failed)
                | (Self::Settled, Self::Refunded)
        )
    }
}

/// A payment. `amount` is in minor units (cents); `currency` is ISO 4217.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Payment {
    pub id: Uuid,
    pub payer: IdentityId,
    pub amount: i64,
    pub currency: String,
    pub reference: Option<String>,
    pub provider_ref: Option<String>,
    pub status: PaymentStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Payment {
    /// Rebuild payments by replaying `payment.*` events.
    pub fn project(events: &[SignedEvent]) -> Vec<Self> {
        let mut payments: Vec<Self> = Vec::new();
        for event in events {
            let payload = &event.body.payload;
            let payment_id = || {
                payload
                    .get("payment_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())
            };
            match event.body.kind.as_str() {
                "payment.initiated" => {
                    let (Some(id), Some(payer)) = (
                        payment_id(),
                        payload
                            .get("payer_id")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|raw| IdentityId::parse(raw).ok()),
                    ) else {
                        continue;
                    };
                    let amount = payload
                        .get("amount")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0);
                    let currency = payload
                        .get("currency")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("EUR")
                        .to_string();
                    let reference = payload
                        .get("reference")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    payments.push(Self {
                        id,
                        payer,
                        amount,
                        currency,
                        reference,
                        provider_ref: None,
                        status: PaymentStatus::Initiated,
                        created_at: event.body.recorded_at,
                        updated_at: event.body.recorded_at,
                    });
                }
                "payment.authorized" => {
                    if let (Some(id), Some(provider_ref)) = (
                        payment_id(),
                        payload
                            .get("provider_ref")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string),
                    ) && let Some(payment) = payments.iter_mut().find(|p| p.id == id)
                    {
                        payment.provider_ref = Some(provider_ref);
                        payment.status = PaymentStatus::Authorized;
                        payment.updated_at = event.body.recorded_at;
                    }
                }
                "payment.settled" => {
                    if let Some(id) = payment_id()
                        && let Some(payment) = payments.iter_mut().find(|p| p.id == id)
                    {
                        payment.status = PaymentStatus::Settled;
                        payment.updated_at = event.body.recorded_at;
                    }
                }
                "payment.failed" => {
                    if let Some(id) = payment_id()
                        && let Some(payment) = payments.iter_mut().find(|p| p.id == id)
                    {
                        payment.status = PaymentStatus::Failed;
                        payment.updated_at = event.body.recorded_at;
                    }
                }
                "payment.refunded" => {
                    if let Some(id) = payment_id()
                        && let Some(payment) = payments.iter_mut().find(|p| p.id == id)
                    {
                        payment.status = PaymentStatus::Refunded;
                        payment.updated_at = event.body.recorded_at;
                    }
                }
                _ => {}
            }
        }
        payments
    }
}

/// PSP abstraction (mock now; SEPA Instant / PSD2 later).
pub trait PaymentProvider: Send + Sync {
    /// Authorize a payment and return a provider reference on success.
    fn authorize(
        &self,
        amount_minor: i64,
        currency: &str,
        reference: &str,
    ) -> Result<String, String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::EventLog;
    use serde_json::json;

    #[test]
    fn transitions_are_validated() {
        use PaymentStatus::*;
        assert!(Initiated.can_transition_to(Authorized));
        assert!(Initiated.can_transition_to(Failed));
        assert!(Authorized.can_transition_to(Settled));
        assert!(Settled.can_transition_to(Refunded));
        assert!(!Initiated.can_transition_to(Settled));
        assert!(!Settled.can_transition_to(Authorized));
    }

    #[test]
    fn projects_payment_lifecycle() {
        let mut log = EventLog::new(EventLog::generate_key());
        let actor = IdentityId::derive("operator");
        let payer = IdentityId::derive("LU-1990-0001");
        let id = Uuid::new_v4();
        log.append(
            "payment.initiated",
            actor.clone(),
            json!({ "payment_id": id, "payer_id": payer, "amount": 2500, "currency": "EUR" }),
        )
        .unwrap();
        log.append(
            "payment.authorized",
            actor.clone(),
            json!({ "payment_id": id, "provider_ref": "mock-1" }),
        )
        .unwrap();
        log.append("payment.settled", actor, json!({ "payment_id": id }))
            .unwrap();

        let payments = Payment::project(log.events());
        assert_eq!(payments.len(), 1);
        assert_eq!(payments[0].id, id);
        assert_eq!(payments[0].amount, 2500);
        assert_eq!(payments[0].status, PaymentStatus::Settled);
        assert_eq!(payments[0].provider_ref.as_deref(), Some("mock-1"));
    }
}

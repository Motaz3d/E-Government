//! Payments — event-sourced, with a pluggable PSP adapter (POC).
//!
//! Payment state is projected from the signed event log
//! (`payment.initiated → authorized → settled`, with `failed`/`refunded`).
//! A [`PaymentProvider`] abstracts the PSP; the default is a mock, with a SEPA
//! Instant (ISO 20022 pain.001) provider and a PSD2 skeleton available.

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
    pub idempotency_key: Option<String>,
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
                    let idempotency_key = payload
                        .get("idempotency_key")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    payments.push(Self {
                        id,
                        payer,
                        amount,
                        currency,
                        reference,
                        idempotency_key,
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

/// A peer-to-peer value transfer (UPI-like), projected from `transfer.executed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transfer {
    pub id: Uuid,
    pub from: IdentityId,
    pub to: IdentityId,
    pub amount: i64,
    pub currency: String,
    pub executed_at: DateTime<Utc>,
}

impl Transfer {
    pub fn project(events: &[SignedEvent]) -> Vec<Self> {
        events
            .iter()
            .filter(|event| event.body.kind == "transfer.executed")
            .filter_map(|event| {
                let payload = &event.body.payload;
                let id = payload
                    .get("transfer_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())?;
                let from = payload
                    .get("from_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                let to = payload
                    .get("to_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                let amount = payload
                    .get("amount")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                let currency = payload
                    .get("currency")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                Some(Self {
                    id,
                    from,
                    to,
                    amount,
                    currency,
                    executed_at: event.body.recorded_at,
                })
            })
            .collect()
    }
}

/// Compute a party's balance from `ledger.credit` / `ledger.debit` events.
pub fn balance(events: &[SignedEvent], party: &IdentityId, currency: &str) -> i64 {
    let net = |kind: &str| -> i64 {
        events
            .iter()
            .filter(|event| event.body.kind == kind)
            .filter(|event| {
                event
                    .body
                    .payload
                    .get("party_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())
                    == Some(party.clone())
            })
            .filter(|event| {
                event
                    .body
                    .payload
                    .get("currency")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("EUR")
                    == currency
            })
            .map(|event| {
                event
                    .body
                    .payload
                    .get("amount")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
            })
            .sum::<i64>()
    };
    net("ledger.credit") - net("ledger.debit")
}

/// A two-phase amount reservation (reserve → commit/release).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Reserved,
    Committed,
    Released,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reservation {
    pub id: Uuid,
    pub party: IdentityId,
    pub amount: i64,
    pub currency: String,
    pub status: ReservationStatus,
}

/// Project reservations from `ledger.reserve` / `ledger.commit` / `ledger.release`.
pub fn reservations(events: &[SignedEvent]) -> Vec<Reservation> {
    let mut out: Vec<Reservation> = Vec::new();
    for event in events {
        let payload = &event.body.payload;
        let id = || {
            payload
                .get("reservation_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| Uuid::parse_str(raw).ok())
        };
        let party = || {
            payload
                .get("party_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| IdentityId::parse(raw).ok())
        };
        match event.body.kind.as_str() {
            "ledger.reserve" => {
                let (Some(id), Some(party), Some(amount)) = (
                    id(),
                    party(),
                    payload.get("amount").and_then(serde_json::Value::as_i64),
                ) else {
                    continue;
                };
                let currency = payload
                    .get("currency")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                out.push(Reservation {
                    id,
                    party,
                    amount,
                    currency,
                    status: ReservationStatus::Reserved,
                });
            }
            "ledger.commit" => {
                if let Some(id) = id()
                    && let Some(r) = out.iter_mut().find(|r| r.id == id)
                {
                    r.status = ReservationStatus::Committed;
                }
            }
            "ledger.release" => {
                if let Some(id) = id()
                    && let Some(r) = out.iter_mut().find(|r| r.id == id)
                {
                    r.status = ReservationStatus::Released;
                }
            }
            _ => {}
        }
    }
    out
}

/// Amount currently locked in active (Reserved) reservations.
pub fn reserved_amount(events: &[SignedEvent], party: &IdentityId, currency: &str) -> i64 {
    reservations(events)
        .iter()
        .filter(|r| {
            r.party == *party && r.currency == currency && r.status == ReservationStatus::Reserved
        })
        .map(|r| r.amount)
        .sum()
}

/// Spendable balance = credited - debited - currently reserved.
pub fn available_balance(events: &[SignedEvent], party: &IdentityId, currency: &str) -> i64 {
    balance(events, party, currency) - reserved_amount(events, party, currency)
}

/// A payment authorization request passed to a [`PaymentProvider`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentRequest {
    pub amount_minor: i64,
    pub currency: String,
    pub reference: Option<String>,
    pub payer_iban: Option<String>,
}

/// PSP abstraction (mock now; SEPA Instant / PSD2 / Stripe adapters).
pub trait PaymentProvider: Send + Sync {
    /// Authorize a payment and return a provider reference on success.
    fn authorize(&self, request: &PaymentRequest) -> Result<String, String>;
}

/// Build a minimal SEPA Instant credit-transfer instruction (ISO 20022
/// `pain.001.001.03`). The payer is the debtor, the platform is the creditor.
pub fn build_sepa_credit_transfer_xml(
    msg_id: &str,
    creditor_name: &str,
    creditor_iban: &str,
    payer_iban: &str,
    amount_minor: i64,
    currency: &str,
    reference: &str,
) -> String {
    let created = Utc::now().to_rfc3339();
    let requested = Utc::now().format("%Y-%m-%d");
    let amount = format!("{:.2}", amount_minor as f64 / 100.0);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>{msg_id}</MsgId>
      <CreDtTm>{created}</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <InitgPty><Nm>{creditor_name}</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>{msg_id}</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>{amount}</CtrlSum>
      <ReqdExctnDt>{requested}</ReqdExctnDt>
      <Dbtr><Nm>Citizen</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>{payer_iban}</IBAN></Id></DbtrAcct>
      <ChrgBr>SLEV</ChrgBr>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>{reference}</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="{currency}">{amount}</InstdAmt></Amt>
        <Cdtr><Nm>{creditor_name}</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>{creditor_iban}</IBAN></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>"#
    )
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
            json!({ "payment_id": id, "payer_id": payer, "amount": 2500, "currency": "EUR", "idempotency_key": "key-1" }),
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
        assert_eq!(payments[0].idempotency_key.as_deref(), Some("key-1"));
    }

    #[test]
    fn sepa_xml_contains_essential_fields() {
        let xml = build_sepa_credit_transfer_xml(
            "sepa-1",
            "E-Government",
            "LU280019400644750000",
            "DE89370400440532013000",
            2500,
            "EUR",
            "app-1",
        );
        assert!(xml.contains("<MsgId>sepa-1</MsgId>"));
        assert!(xml.contains("DE89370400440532013000"));
        assert!(xml.contains("LU280019400644750000"));
        assert!(xml.contains("25.00"));
    }
}

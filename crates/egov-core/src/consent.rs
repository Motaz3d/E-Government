//! Consent — a subject grants a grantee access to scoped data for a purpose
//! and a bounded period (Singpass MyInfo / India DEPA pattern).
//!
//! State is projected from the signed event log (`consent.granted` /
//! `consent.revoked`), so every grant and revocation is auditable.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentStatus {
    Active,
    Revoked,
    Expired,
}

impl ConsentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Consent {
    pub id: Uuid,
    pub subject: IdentityId,
    pub grantee: IdentityId,
    pub scope: Vec<String>,
    pub purpose: String,
    pub valid_until: DateTime<Utc>,
    pub status: ConsentStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Consent {
    /// Rebuild consents from `consent.*` events, evaluating expiry as of `now`.
    pub fn project(events: &[SignedEvent], now: DateTime<Utc>) -> Vec<Self> {
        let mut consents: Vec<Self> = Vec::new();
        for event in events {
            let payload = &event.body.payload;
            let id = || {
                payload
                    .get("consent_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())
            };
            match event.body.kind.as_str() {
                "consent.granted" => {
                    let (Some(id), Some(subject), Some(grantee)) = (
                        id(),
                        payload
                            .get("subject_id")
                            .and_then(Value::as_str)
                            .and_then(|raw| IdentityId::parse(raw).ok()),
                        payload
                            .get("grantee_id")
                            .and_then(Value::as_str)
                            .and_then(|raw| IdentityId::parse(raw).ok()),
                    ) else {
                        continue;
                    };
                    let scope = payload
                        .get("scope")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let purpose = payload
                        .get("purpose")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let valid_until = payload
                        .get("valid_until")
                        .and_then(Value::as_str)
                        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or(event.body.recorded_at);
                    consents.push(Self {
                        id,
                        subject,
                        grantee,
                        scope,
                        purpose,
                        valid_until,
                        status: ConsentStatus::Active,
                        created_at: event.body.recorded_at,
                        updated_at: event.body.recorded_at,
                    });
                }
                "consent.revoked" => {
                    if let Some(id) = id()
                        && let Some(consent) = consents.iter_mut().find(|c| c.id == id)
                    {
                        consent.status = ConsentStatus::Revoked;
                        consent.updated_at = event.body.recorded_at;
                    }
                }
                _ => {}
            }
        }
        for consent in &mut consents {
            if consent.status == ConsentStatus::Active && now > consent.valid_until {
                consent.status = ConsentStatus::Expired;
            }
        }
        consents
    }

    /// Whether the consent is currently active and unexpired.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.status == ConsentStatus::Active && now <= self.valid_until
    }

    /// Whether the consent covers the requested scope item.
    pub fn covers(&self, scope: &str) -> bool {
        self.scope.iter().any(|s| s == scope || s == "*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::EventLog;
    use serde_json::json;

    #[test]
    fn projects_grant_revoke_and_expiry() {
        let mut log = EventLog::new(EventLog::generate_key());
        let subject = IdentityId::derive("LU-1990-0001");
        let grantee = IdentityId::derive("LU-agency-1");
        let id = Uuid::new_v4();
        let now = Utc::now();
        let future = (now + chrono::Duration::days(1)).to_rfc3339();

        log.append(
            "consent.granted",
            subject.clone(),
            json!({
                "consent_id": id,
                "subject_id": subject,
                "grantee_id": grantee,
                "scope": ["name", "address"],
                "purpose": "tax filing",
                "valid_until": future,
            }),
        )
        .unwrap();

        let consents = Consent::project(log.events(), now);
        assert_eq!(consents.len(), 1);
        assert!(consents[0].is_active(now));
        assert!(consents[0].covers("name"));
        assert!(!consents[0].covers("payments"));

        log.append(
            "consent.revoked",
            grantee.clone(),
            json!({ "consent_id": id }),
        )
        .unwrap();
        let consents = Consent::project(log.events(), now);
        assert_eq!(consents[0].status, ConsentStatus::Revoked);
        assert!(!consents[0].is_active(now));
    }

    #[test]
    fn expired_consent_is_not_active() {
        let mut log = EventLog::new(EventLog::generate_key());
        let subject = IdentityId::derive("LU-1990-0001");
        let grantee = IdentityId::derive("LU-agency-1");
        let past = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        log.append(
            "consent.granted",
            subject.clone(),
            json!({
                "consent_id": Uuid::new_v4(),
                "subject_id": subject,
                "grantee_id": grantee,
                "scope": ["name"],
                "purpose": "test",
                "valid_until": past,
            }),
        )
        .unwrap();
        let consents = Consent::project(log.events(), Utc::now());
        assert_eq!(consents[0].status, ConsentStatus::Expired);
        assert!(!consents[0].is_active(Utc::now()));
    }
}

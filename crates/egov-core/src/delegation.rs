//! Delegation — a principal grants a delegate authority to act on their behalf
//! (power of attorney) for a scoped, bounded period (Suomi.fi mandates pattern).
//!
//! State is projected from the signed event log (`delegation.granted` /
//! `delegation.revoked`), so every grant and revocation is auditable.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationStatus {
    Active,
    Revoked,
    Expired,
}

impl DelegationStatus {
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
pub struct Delegation {
    pub id: Uuid,
    pub principal: IdentityId,
    pub delegate: IdentityId,
    pub scope: Vec<String>,
    pub valid_until: DateTime<Utc>,
    pub status: DelegationStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Delegation {
    /// Rebuild delegations from `delegation.*` events, evaluating expiry as of `now`.
    pub fn project(events: &[SignedEvent], now: DateTime<Utc>) -> Vec<Self> {
        let mut delegations: Vec<Self> = Vec::new();
        for event in events {
            let payload = &event.body.payload;
            let id = || {
                payload
                    .get("delegation_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())
            };
            match event.body.kind.as_str() {
                "delegation.granted" => {
                    let (Some(id), Some(principal), Some(delegate)) = (
                        id(),
                        payload
                            .get("principal_id")
                            .and_then(Value::as_str)
                            .and_then(|raw| IdentityId::parse(raw).ok()),
                        payload
                            .get("delegate_id")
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
                    let valid_until = payload
                        .get("valid_until")
                        .and_then(Value::as_str)
                        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or(event.body.recorded_at);
                    delegations.push(Self {
                        id,
                        principal,
                        delegate,
                        scope,
                        valid_until,
                        status: DelegationStatus::Active,
                        created_at: event.body.recorded_at,
                        updated_at: event.body.recorded_at,
                    });
                }
                "delegation.revoked" => {
                    if let Some(id) = id()
                        && let Some(d) = delegations.iter_mut().find(|d| d.id == id)
                    {
                        d.status = DelegationStatus::Revoked;
                        d.updated_at = event.body.recorded_at;
                    }
                }
                _ => {}
            }
        }
        for d in &mut delegations {
            if d.status == DelegationStatus::Active && now > d.valid_until {
                d.status = DelegationStatus::Expired;
            }
        }
        delegations
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.status == DelegationStatus::Active && now <= self.valid_until
    }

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
        let principal = IdentityId::derive("LU-1990-0001");
        let delegate = IdentityId::derive("LU-1990-0002");
        let id = Uuid::new_v4();
        let future = (Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        log.append(
            "delegation.granted",
            principal.clone(),
            json!({
                "delegation_id": id,
                "principal_id": principal,
                "delegate_id": delegate,
                "scope": ["application"],
                "valid_until": future,
            }),
        )
        .unwrap();

        let delegations = Delegation::project(log.events(), Utc::now());
        assert_eq!(delegations.len(), 1);
        assert!(delegations[0].is_active(Utc::now()));
        assert!(delegations[0].covers("application"));
        assert!(!delegations[0].covers("payment"));

        log.append(
            "delegation.revoked",
            principal.clone(),
            json!({ "delegation_id": id }),
        )
        .unwrap();
        let delegations = Delegation::project(log.events(), Utc::now());
        assert_eq!(delegations[0].status, DelegationStatus::Revoked);
        assert!(!delegations[0].is_active(Utc::now()));
    }
}

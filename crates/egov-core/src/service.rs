//! Service catalogue — discoverable, federation-ready service descriptions
//! (X-Road-lite pattern: an organization exposes a named, versioned service).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub id: Uuid,
    pub owner: IdentityId,
    pub name: String,
    pub description: String,
    pub endpoint: String,
    pub version: String,
    pub registered_at: DateTime<Utc>,
}

impl Service {
    /// Rebuild the catalogue from `service.registered` events.
    pub fn project(events: &[SignedEvent]) -> Vec<Self> {
        events
            .iter()
            .filter(|event| event.body.kind == "service.registered")
            .filter_map(|event| {
                let payload = &event.body.payload;
                let id = payload
                    .get("service_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())?;
                let owner = payload
                    .get("owner_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                let name = payload
                    .get("name")
                    .and_then(serde_json::Value::as_str)?
                    .to_string();
                let description = payload
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let endpoint = payload
                    .get("endpoint")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let version = payload
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("1.0")
                    .to_string();
                Some(Self {
                    id,
                    owner,
                    name,
                    description,
                    endpoint,
                    version,
                    registered_at: event.body.recorded_at,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::EventLog;
    use serde_json::json;

    #[test]
    fn projects_registered_services() {
        let mut log = EventLog::new(EventLog::generate_key());
        let owner = IdentityId::derive("LU-agency-1");
        log.append(
            "service.registered",
            owner.clone(),
            json!({
                "service_id": Uuid::new_v4(),
                "owner_id": owner,
                "name": "tax lookup",
                "description": "Get tax status",
                "endpoint": "https://api.gov/tax",
                "version": "1.0",
            }),
        )
        .unwrap();
        let services = Service::project(log.events());
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "tax lookup");
        assert_eq!(services[0].owner, owner);
    }
}

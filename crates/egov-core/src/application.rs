//! Administrative applications and their workflow.
//!
//! The workflow state is never stored directly: it is projected from the signed
//! event log (`application.submitted` / `application.transitioned`), so it is
//! auditable by construction.
//!
//! Allowed transitions: `submitted -> in_review`, `in_review -> approved | rejected`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationStatus {
    Submitted,
    InReview,
    Approved,
    Rejected,
}

impl ApplicationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::InReview => "in_review",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "submitted" => Some(Self::Submitted),
            "in_review" => Some(Self::InReview),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Submitted, Self::InReview)
                | (Self::InReview, Self::Approved)
                | (Self::InReview, Self::Rejected)
        )
    }
}

/// An administrative application (a citizen request being processed by an office).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Application {
    pub id: Uuid,
    pub subject: IdentityId,
    pub service: String,
    pub data: Value,
    pub status: ApplicationStatus,
    pub submitted_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Application {
    /// Rebuild all applications by replaying the relevant events in order.
    pub fn project(events: &[SignedEvent]) -> Vec<Self> {
        let mut applications: Vec<Self> = Vec::new();
        for event in events {
            let payload = &event.body.payload;
            match event.body.kind.as_str() {
                "application.submitted" => {
                    let Some(id) = payload
                        .get("application_id")
                        .and_then(Value::as_str)
                        .and_then(|raw| Uuid::parse_str(raw).ok())
                    else {
                        continue;
                    };
                    let Some(subject) = payload
                        .get("subject_id")
                        .and_then(Value::as_str)
                        .and_then(|raw| IdentityId::parse(raw).ok())
                    else {
                        continue;
                    };
                    let service = payload
                        .get("service")
                        .and_then(Value::as_str)
                        .unwrap_or("general")
                        .to_string();
                    let data = payload.get("data").cloned().unwrap_or(Value::Null);
                    applications.push(Self {
                        id,
                        subject,
                        service,
                        data,
                        status: ApplicationStatus::Submitted,
                        submitted_at: event.body.recorded_at,
                        updated_at: event.body.recorded_at,
                    });
                }
                "application.transitioned" => {
                    let Some(id) = payload
                        .get("application_id")
                        .and_then(Value::as_str)
                        .and_then(|raw| Uuid::parse_str(raw).ok())
                    else {
                        continue;
                    };
                    let Some(to) = payload
                        .get("to")
                        .and_then(Value::as_str)
                        .and_then(ApplicationStatus::parse)
                    else {
                        continue;
                    };
                    if let Some(application) = applications.iter_mut().find(|a| a.id == id) {
                        application.status = to;
                        application.updated_at = event.body.recorded_at;
                    }
                }
                _ => {}
            }
        }
        applications
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::EventLog;
    use serde_json::json;

    #[test]
    fn transitions_are_validated() {
        use ApplicationStatus::*;
        assert!(Submitted.can_transition_to(InReview));
        assert!(!Submitted.can_transition_to(Approved));
        assert!(InReview.can_transition_to(Approved));
        assert!(InReview.can_transition_to(Rejected));
        assert!(!Approved.can_transition_to(InReview));
        assert!(!Rejected.can_transition_to(Approved));
    }

    #[test]
    fn projects_status_from_events() {
        let mut log = EventLog::new(EventLog::generate_key());
        let actor = IdentityId::derive("operator");
        let subject = IdentityId::derive("LU-1990-0001");
        let id = Uuid::new_v4();

        log.append(
            "application.submitted",
            actor.clone(),
            json!({ "application_id": id, "subject_id": subject, "service": "residence", "data": {} }),
        )
        .unwrap();
        log.append(
            "application.transitioned",
            actor.clone(),
            json!({ "application_id": id, "to": "in_review" }),
        )
        .unwrap();
        log.append(
            "application.transitioned",
            actor,
            json!({ "application_id": id, "to": "approved" }),
        )
        .unwrap();

        let applications = Application::project(log.events());
        assert_eq!(applications.len(), 1);
        assert_eq!(applications[0].id, id);
        assert_eq!(applications[0].status, ApplicationStatus::Approved);
        assert_eq!(applications[0].service, "residence");
    }
}

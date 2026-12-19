//! Notification abstraction (SMS / email / push) — POC.
//!
//! Providers implement [`Notifier`]; the platform records every attempt as a
//! `notification.sent` event so delivery is auditable.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Sms,
    Email,
    Push,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub to: String,
    pub channel: Channel,
    pub message: String,
}

/// A delivery channel provider (SMS gateway, SMTP relay, push service, …).
pub trait Notifier: Send + Sync {
    fn send(&self, notification: &Notification) -> Result<(), String>;
}

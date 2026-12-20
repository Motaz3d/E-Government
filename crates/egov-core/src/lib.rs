//! Core of the open sovereign e-government platform.
//!
//! Three primitives everything else is built on:
//! - [`identity`]: the identity core, a stable `did:egov:` identifier per person/entity.
//! - [`envelope`]: every interaction is a signed-off request/response pair.
//! - [`event_log`]: every state change is a signed, hash-chained, append-only event.

pub mod application;
pub mod consent;
pub mod delegation;
pub mod document;
pub mod envelope;
pub mod event_log;
pub mod exchange;
pub mod iban;
pub mod identity;
pub mod notify;
pub mod otp;
pub mod payment;
pub mod rbac;
pub mod service;
pub mod timestamp;
pub mod vc;

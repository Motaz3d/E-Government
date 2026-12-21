//! HTTP layer: axum + Maud server-side rendering + HTMX fragments,
//! on top of the core primitives in `egov-core`.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use egov_core::application::{Application, ApplicationStatus};
use egov_core::consent::Consent;
use egov_core::delegation::Delegation;
use egov_core::document::{SignedDocument, SignedTimestamp, TimestampToken};
use egov_core::envelope::{RequestEnvelope, ResponseEnvelope};
use egov_core::event_log::{EventLog, LogError};
use egov_core::exchange::{DataResponse, SignedDataResponse};
use egov_core::identity::{
    Identity, IdentityError, IdentityId, IdentityStore, InMemoryIdentityStore,
};
use egov_core::notify::{Channel, Notification, Notifier};
use egov_core::otp;
use egov_core::payment::{
    Payment, PaymentProvider, PaymentRequest, PaymentStatus, Transfer, available_balance, balance,
    build_sepa_credit_transfer_xml,
};
use egov_core::rbac::Role;
use egov_core::service::Service;
use egov_core::vc::{
    Credential, Disclosure, ISSUER_DID, SignedCredential, SignedDisclosure, SignedStatusList,
    StatusList2021, build_revocation_list,
};
use maud::Markup;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

pub mod auth;
pub mod key;
pub mod ratelimit;
pub mod storage;
pub mod templates;
pub mod webhook;

use crate::auth::AuthState;
use crate::storage::{Database, SqliteIdentityStore};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("storage: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("event log: {0}")]
    Log(#[from] LogError),
    #[error("corrupt stored value: {0}")]
    Corrupt(String),
}

/// Shared, thread-safe application state.
#[derive(Clone)]
pub struct AppState(Arc<Mutex<App>>);

/// The application: civil registry, signed event log, issuance keys, and operator auth.
pub struct App {
    pub identities: Box<dyn IdentityStore>,
    pub log: EventLog,
    /// Credential-issuance signing keys; the last one is current (rotation appends).
    pub(crate) issuance_keys: Vec<SigningKey>,
    pub(crate) events_db: Option<Database>,
    pub(crate) auth: AuthState,
    pub(crate) totp_secrets: HashMap<IdentityId, Vec<u8>>,
    pub(crate) notifier: Box<dyn Notifier>,
    pub(crate) payment_provider: Box<dyn PaymentProvider>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

struct ConsoleNotifier;

impl Notifier for ConsoleNotifier {
    fn send(&self, notification: &Notification) -> Result<(), String> {
        tracing::info!(
            to = %notification.to,
            channel = ?notification.channel,
            "notification: {}",
            notification.message
        );
        Ok(())
    }
}

struct MockPaymentProvider;

impl PaymentProvider for MockPaymentProvider {
    fn authorize(&self, request: &PaymentRequest) -> Result<String, String> {
        tracing::info!(amount_minor = request.amount_minor, currency = %request.currency, "mock payment authorized");
        Ok(format!("mock-{}", Uuid::new_v4()))
    }
}

/// SEPA Instant provider: validates IBANs and produces an ISO 20022 `pain.001`
/// credit-transfer instruction, submitting it to `SEPA_GATEWAY_URL` when set.
struct SepaProvider {
    creditor_iban: String,
    creditor_name: String,
}

impl SepaProvider {
    fn from_env() -> Self {
        Self {
            creditor_iban: std::env::var("SEPA_CREDITOR_IBAN").unwrap_or_default(),
            creditor_name: std::env::var("SEPA_CREDITOR_NAME")
                .unwrap_or_else(|_| "E-Government".to_string()),
        }
    }
}

impl PaymentProvider for SepaProvider {
    fn authorize(&self, request: &PaymentRequest) -> Result<String, String> {
        if !egov_core::iban::validate_iban(&self.creditor_iban) {
            return Err("SEPA creditor IBAN is invalid (set SEPA_CREDITOR_IBAN)".to_string());
        }
        let payer_iban = request
            .payer_iban
            .as_deref()
            .ok_or("payer_iban is required for SEPA payments")?;
        if !egov_core::iban::validate_iban(payer_iban) {
            return Err(format!("invalid payer IBAN: {payer_iban}"));
        }
        let msg_id = format!("sepa-{}", Uuid::new_v4());
        let xml = build_sepa_credit_transfer_xml(
            &msg_id,
            &self.creditor_name,
            &self.creditor_iban,
            payer_iban,
            request.amount_minor,
            &request.currency,
            request.reference.as_deref().unwrap_or(""),
        );
        if let Ok(gateway_url) = std::env::var("SEPA_GATEWAY_URL") {
            let response = ureq::post(&gateway_url)
                .set("Content-Type", "application/xml")
                .send_string(&xml)
                .map_err(|err| format!("SEPA gateway transport error: {err}"))?;
            if response.status() >= 400 {
                return Err(format!(
                    "SEPA gateway rejected payment: {}",
                    response.status()
                ));
            }
        } else {
            tracing::info!(
                bytes = xml.len(),
                "SEPA pain.001 generated (no SEPA_GATEWAY_URL configured)"
            );
        }
        Ok(msg_id)
    }
}

struct Psd2Provider;

impl PaymentProvider for Psd2Provider {
    fn authorize(&self, _request: &PaymentRequest) -> Result<String, String> {
        Err("PSD2 provider not configured: set PSD2_* environment variables".to_string())
    }
}

/// Stripe provider: creates a PaymentIntent against Stripe's API (works in test
/// mode with `STRIPE_SECRET_KEY`). Ready to use once a key is provided.
struct StripeProvider {
    secret_key: String,
}

impl StripeProvider {
    fn from_env() -> Self {
        Self {
            secret_key: std::env::var("STRIPE_SECRET_KEY").unwrap_or_default(),
        }
    }
}

impl PaymentProvider for StripeProvider {
    fn authorize(&self, request: &PaymentRequest) -> Result<String, String> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        if !self.secret_key.starts_with("sk_") {
            return Err("Stripe provider not configured: set STRIPE_SECRET_KEY".to_string());
        }
        let amount = request.amount_minor.to_string();
        let currency = request.currency.clone();
        let auth = format!("Basic {}", STANDARD.encode(format!("{}:", self.secret_key)));
        let response = ureq::post("https://api.stripe.com/v1/payment_intents")
            .set("Authorization", &auth)
            .send_form(&[
                ("amount", amount.as_str()),
                ("currency", currency.as_str()),
                ("automatic_payment_methods[enabled]", "true"),
            ])
            .map_err(|err| format!("Stripe transport error: {err}"))?;
        if response.status() >= 400 {
            return Err(format!("Stripe rejected payment: {}", response.status()));
        }
        let body_text = response.into_string().map_err(|err| err.to_string())?;
        let body: Value = serde_json::from_str(&body_text).map_err(|err| err.to_string())?;
        Ok(body
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("stripe-unknown")
            .to_string())
    }
}

fn payment_provider() -> Box<dyn PaymentProvider> {
    match std::env::var("PAYMENT_PROVIDER")
        .as_deref()
        .unwrap_or("mock")
    {
        "sepa" => Box::new(SepaProvider::from_env()),
        "psd2" => Box::new(Psd2Provider),
        "stripe" => Box::new(StripeProvider::from_env()),
        _ => Box::new(MockPaymentProvider),
    }
}

impl App {
    /// In-memory application (used by tests).
    pub fn new() -> Self {
        Self {
            identities: Box::new(InMemoryIdentityStore::new()),
            log: EventLog::new(EventLog::generate_key()),
            issuance_keys: vec![EventLog::generate_key()],
            events_db: None,
            auth: AuthState::new(),
            totp_secrets: HashMap::new(),
            notifier: Box::new(ConsoleNotifier),
            payment_provider: payment_provider(),
        }
    }

    /// Persistent application backed by SQLite.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let db = Database::open(path.as_ref())?;
        let passphrase = key::passphrase();
        let seed = match db.load_signing_seed(&passphrase)? {
            Some(seed) => seed,
            None => {
                let seed = EventLog::generate_key().to_bytes();
                db.save_signing_seed(seed, &passphrase)?;
                seed
            }
        };
        let log = EventLog::from_events(SigningKey::from_bytes(&seed), db.load_events()?)?;

        let issuance_seeds = db.load_issuance_seeds(&passphrase)?;
        let issuance_keys: Vec<SigningKey> = if issuance_seeds.is_empty() {
            let seeds = vec![EventLog::generate_key().to_bytes()];
            db.save_issuance_seeds(&seeds, &passphrase)?;
            seeds
                .into_iter()
                .map(|s| SigningKey::from_bytes(&s))
                .collect()
        } else {
            issuance_seeds
                .into_iter()
                .map(|s| SigningKey::from_bytes(&s))
                .collect()
        };

        let identities = Box::new(SqliteIdentityStore::open(path.as_ref())?);
        let mut auth = AuthState::new();
        auth.load(&db)?;
        if let Ok(admin) = std::env::var("EGOV_BOOTSTRAP_ADMIN") {
            let admin = admin.trim();
            if !admin.is_empty() && !auth.has_role(admin) {
                auth.set_role(admin, Role::Admin);
                db.save_role(admin, Role::Admin.as_str())?;
            }
        }
        Ok(Self {
            identities,
            log,
            issuance_keys,
            events_db: Some(db),
            auth,
            totp_secrets: HashMap::new(),
            notifier: Box::new(ConsoleNotifier),
            payment_provider: payment_provider(),
        })
    }

    /// Append an event to the in-memory chain and, when persistent, to the database.
    fn append_event(&mut self, kind: &str, actor: IdentityId, payload: Value) {
        match self.log.append(kind, actor, payload) {
            Ok(event) => {
                if let Some(db) = &self.events_db
                    && let Err(err) = db.insert_event(event)
                {
                    tracing::error!(%err, "failed to persist event");
                }
            }
            Err(err) => tracing::error!(%err, "failed to append event"),
        }
    }

    /// Register an identity and record the event in the audit log.
    pub fn register_identity(
        &mut self,
        registry_key: &str,
        display_name: &str,
        actor: &IdentityId,
    ) -> Result<Identity, IdentityError> {
        let identity = Identity {
            id: IdentityId::derive(registry_key),
            display_name: display_name.to_string(),
            created_at: Utc::now(),
        };
        self.identities.insert(identity.clone())?;
        self.append_event(
            "identity.registered",
            actor.clone(),
            json!({ "identity_id": identity.id, "display_name": identity.display_name }),
        );
        Ok(identity)
    }

    /// Handle a request envelope without a session (no sensitive actions allowed).
    pub fn handle(&mut self, request: &RequestEnvelope) -> ResponseEnvelope {
        self.handle_with_auth(request, None)
    }

    /// Handle a request envelope, enforcing a valid session for sensitive
    /// actions and the operator's role for staff actions.
    pub fn handle_with_auth(
        &mut self,
        request: &RequestEnvelope,
        session: Option<&str>,
    ) -> ResponseEnvelope {
        let operator = session.and_then(|token| self.auth.session(token).map(str::to_string));
        let role = operator.as_deref().map(|username| self.auth.role(username));
        let response = match role {
            Some(role) if is_sensitive(&request.action) && !role.allows(&request.action) => {
                ResponseEnvelope::forbidden(
                    request,
                    format!(
                        "role {} is not allowed to perform {}",
                        role.as_str(),
                        request.action
                    ),
                )
            }
            Some(_) => self.dispatch(request, session),
            None if !is_sensitive(&request.action) => self.dispatch(request, None),
            None => ResponseEnvelope::unauthorized(request),
        };
        let mut audit = json!({ "action": request.action, "status": response.status });
        if let Some(username) = operator {
            audit["operator"] = json!(username);
        }
        if let Some(role) = role {
            audit["role"] = json!(role.as_str());
        }
        self.append_event("audit.request", request.actor.clone(), audit);
        response
    }

    fn dispatch(&mut self, request: &RequestEnvelope, session: Option<&str>) -> ResponseEnvelope {
        match request.action.as_str() {
            "identity.register" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let Some(display_name) =
                    request.payload.get("display_name").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.display_name is required");
                };
                match self.register_identity(registry_key, display_name, &request.actor) {
                    Ok(identity) => ResponseEnvelope::ok(request, json!({ "identity": identity })),
                    Err(err) => ResponseEnvelope::rejected(request, err.to_string()),
                }
            }
            "identity.get" => {
                let Some(raw_id) = request.payload.get("id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.id is required");
                };
                let id = match IdentityId::parse(raw_id) {
                    Ok(id) => id,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                match self.identities.get(&id) {
                    Some(identity) => {
                        ResponseEnvelope::ok(request, json!({ "identity": identity }))
                    }
                    None => ResponseEnvelope::not_found(request, format!("unknown identity {id}")),
                }
            }
            "identity.list" => {
                let identities = self.identities.list();
                ResponseEnvelope::ok(request, json!({ "identities": identities }))
            }
            "identity.link" => {
                let Some(token) = session else {
                    return ResponseEnvelope::unauthorized(request);
                };
                let Some(username) = self.auth.session(token).map(str::to_string) else {
                    return ResponseEnvelope::unauthorized(request);
                };
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let identity = IdentityId::derive(registry_key);
                if self.identities.get(&identity).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown identity {identity}"),
                    );
                }
                self.auth.link_identity(&username, identity.clone());
                self.persist_operator(&username);
                if let Some(db) = &self.events_db
                    && let Err(err) = db.save_link(&username, identity.as_str())
                {
                    tracing::error!(%err, "failed to persist identity link");
                }
                self.append_event(
                    "identity.linked",
                    identity.clone(),
                    json!({ "operator": username, "identity": identity }),
                );
                ResponseEnvelope::ok(request, json!({ "linked": true, "identity": identity }))
            }
            "operator.list" => {
                let operators: Vec<Value> = self
                    .auth
                    .operator_directory()
                    .into_iter()
                    .map(|(username, role, registered)| {
                        json!({
                            "username": username,
                            "role": role.as_str(),
                            "registered": registered,
                        })
                    })
                    .collect();
                ResponseEnvelope::ok(request, json!({ "operators": operators }))
            }
            "operator.role_set" => {
                let Some(username) = request.payload.get("username").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.username is required");
                };
                let Some(raw_role) = request.payload.get("role").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.role is required");
                };
                let Some(role) = Role::parse(raw_role) else {
                    return ResponseEnvelope::rejected(
                        request,
                        format!("unknown role {}", raw_role),
                    );
                };
                let by = session
                    .and_then(|token| self.auth.session(token))
                    .map(str::to_string);
                self.set_role(username, role);
                self.append_event(
                    "operator.role_set",
                    request.actor.clone(),
                    json!({ "username": username, "role": role.as_str(), "by": by }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "username": username, "role": role.as_str() }),
                )
            }
            "event.list" => {
                let events = self.log.events();
                ResponseEnvelope::ok(request, json!({ "events": events }))
            }
            "event.get" => {
                let Some(seq) = request.payload.get("seq").and_then(Value::as_u64) else {
                    return ResponseEnvelope::rejected(request, "payload.seq is required");
                };
                match self.log.events().iter().find(|event| event.body.seq == seq) {
                    Some(event) => ResponseEnvelope::ok(request, json!({ "event": event })),
                    None => {
                        ResponseEnvelope::not_found(request, format!("no event with seq {seq}"))
                    }
                }
            }
            "event.verify" => {
                let chain_ok = self.log.verify().is_ok();
                ResponseEnvelope::ok(
                    request,
                    json!({ "chain_ok": chain_ok, "events": self.log.len() }),
                )
            }
            "certificate.issue" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                let credential_type = request
                    .payload
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("EducationalCertificate");
                let claims = request.payload.get("claims").cloned().unwrap_or(json!({}));
                let issuer = IdentityId::parse(ISSUER_DID).expect("static issuer DID");
                let credential = Credential::new(issuer, subject.clone(), credential_type, claims);
                let signed = SignedCredential::issue(
                    credential,
                    self.issuance_keys
                        .last()
                        .expect("at least one issuance key"),
                );
                self.append_event(
                    "certificate.issued",
                    request.actor.clone(),
                    json!({ "credential": signed.clone(), "subject": subject }),
                );
                ResponseEnvelope::ok(request, json!({ "credential": signed }))
            }
            "certificate.list" => {
                let credentials: Vec<Value> = self
                    .log
                    .events()
                    .iter()
                    .filter(|event| event.body.kind == "certificate.issued")
                    .filter_map(|event| event.body.payload.get("credential").cloned())
                    .collect();
                ResponseEnvelope::ok(request, json!({ "credentials": credentials }))
            }
            "certificate.verify" => {
                let Some(value) = request.payload.get("credential") else {
                    return ResponseEnvelope::rejected(request, "payload.credential is required");
                };
                match serde_json::from_value::<SignedCredential>(value.clone()) {
                    Ok(signed) => {
                        let signature_valid = self
                            .issuance_keys
                            .iter()
                            .any(|key| signed.verify(&key.verifying_key()));
                        let revoked = self
                            .revoked_credential_ids()
                            .contains(&signed.credential.id);
                        ResponseEnvelope::ok(
                            request,
                            json!({
                                "verified": signature_valid && !revoked,
                                "revoked": revoked,
                            }),
                        )
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("invalid credential: {err}"))
                    }
                }
            }
            "certificate.status_list" => {
                ResponseEnvelope::ok(request, json!({ "status_list": self.build_status_list() }))
            }
            "certificate.revoke" => {
                let Some(credential_id) =
                    request.payload.get("credential_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.credential_id is required",
                    );
                };
                let exists = self
                    .issued_credentials()
                    .iter()
                    .any(|credential| credential.credential.id == credential_id);
                if !exists {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown credential {credential_id}"),
                    );
                }
                let reason = request
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.append_event(
                    "certificate.revoked",
                    request.actor.clone(),
                    json!({ "credential_id": credential_id, "reason": reason }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "revoked": true, "credential_id": credential_id }),
                )
            }
            "application.submit" => {
                let subject = if let Some(raw) =
                    request.payload.get("subject_id").and_then(Value::as_str)
                {
                    match IdentityId::parse(raw) {
                        Ok(subject) => subject,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    }
                } else if let Some(key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                {
                    IdentityId::derive(key)
                } else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.subject_id or payload.registry_key is required",
                    );
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                if let Some(delegate_raw) =
                    request.payload.get("delegate_id").and_then(Value::as_str)
                {
                    let delegate = match IdentityId::parse(delegate_raw) {
                        Ok(delegate) => delegate,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if !self.delegated(&subject, &delegate, "application") {
                        return ResponseEnvelope::rejected(
                            request,
                            "no active delegation for application",
                        );
                    }
                }
                let service = request
                    .payload
                    .get("service")
                    .and_then(Value::as_str)
                    .unwrap_or("general")
                    .to_string();
                let data = request.payload.get("data").cloned().unwrap_or(json!({}));
                let application_id = Uuid::new_v4();
                self.append_event(
                    "application.submitted",
                    request.actor.clone(),
                    json!({
                        "application_id": application_id,
                        "subject_id": subject,
                        "service": service,
                        "data": data,
                    }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "application_id": application_id, "status": "submitted" }),
                )
            }
            "application.transition" => {
                let Some(id_raw) = request
                    .payload
                    .get("application_id")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.application_id is required",
                    );
                };
                let application_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid application_id"),
                };
                let Some(to_raw) = request.payload.get("to").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.to is required");
                };
                let Some(to) = ApplicationStatus::parse(to_raw) else {
                    return ResponseEnvelope::rejected(
                        request,
                        format!("unknown status: {to_raw}"),
                    );
                };
                let Some(application) = self
                    .applications()
                    .into_iter()
                    .find(|a| a.id == application_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown application {application_id}"),
                    );
                };
                if !application.status.can_transition_to(to) {
                    return ResponseEnvelope::rejected(
                        request,
                        format!(
                            "cannot transition from {} to {}",
                            application.status.as_str(),
                            to.as_str()
                        ),
                    );
                }
                let note = request
                    .payload
                    .get("note")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.append_event(
                    "application.transitioned",
                    request.actor.clone(),
                    json!({
                        "application_id": application_id,
                        "from": application.status,
                        "to": to,
                        "note": note,
                    }),
                );
                if to == ApplicationStatus::Approved {
                    let issuer = IdentityId::parse(ISSUER_DID).expect("static issuer DID");
                    let claims = json!({
                        "service": application.service,
                        "application_id": application_id,
                    });
                    let credential = Credential::new(
                        issuer,
                        application.subject.clone(),
                        "ServiceCertificate",
                        claims,
                    );
                    let signed = SignedCredential::issue(
                        credential,
                        self.issuance_keys
                            .last()
                            .expect("at least one issuance key"),
                    );
                    self.append_event(
                        "certificate.issued",
                        request.actor.clone(),
                        json!({ "credential": signed.clone(), "subject": application.subject }),
                    );
                    ResponseEnvelope::ok(
                        request,
                        json!({ "application_id": application_id, "status": to, "credential": signed }),
                    )
                } else {
                    ResponseEnvelope::ok(
                        request,
                        json!({ "application_id": application_id, "status": to }),
                    )
                }
            }
            "application.get" => {
                let Some(id_raw) = request
                    .payload
                    .get("application_id")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.application_id is required",
                    );
                };
                let application_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid application_id"),
                };
                match self
                    .applications()
                    .into_iter()
                    .find(|a| a.id == application_id)
                {
                    Some(application) => {
                        ResponseEnvelope::ok(request, json!({ "application": application }))
                    }
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("unknown application {application_id}"),
                    ),
                }
            }
            "application.list" => {
                ResponseEnvelope::ok(request, json!({ "applications": self.applications() }))
            }
            "consent.grant" => {
                let subject = if let Some(raw) =
                    request.payload.get("subject_id").and_then(Value::as_str)
                {
                    match IdentityId::parse(raw) {
                        Ok(subject) => subject,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    }
                } else if let Some(key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                {
                    IdentityId::derive(key)
                } else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.subject_id or payload.registry_key is required",
                    );
                };
                let Some(grantee_raw) = request.payload.get("grantee_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.grantee_id is required");
                };
                let grantee = match IdentityId::parse(grantee_raw) {
                    Ok(grantee) => grantee,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                if self.identities.get(&grantee).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown grantee {grantee}"),
                    );
                }
                if let Some(delegate_raw) =
                    request.payload.get("delegate_id").and_then(Value::as_str)
                {
                    let delegate = match IdentityId::parse(delegate_raw) {
                        Ok(delegate) => delegate,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if !self.delegated(&subject, &delegate, "consent") {
                        return ResponseEnvelope::rejected(
                            request,
                            "no active delegation for consent",
                        );
                    }
                }
                let scope: Vec<String> = request
                    .payload
                    .get("scope")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if scope.is_empty() {
                    return ResponseEnvelope::rejected(request, "payload.scope is required");
                }
                let purpose = request
                    .payload
                    .get("purpose")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let valid_until = request
                    .payload
                    .get("valid_until")
                    .and_then(Value::as_str)
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|| Utc::now() + chrono::Duration::days(30));
                let consent_id = Uuid::new_v4();
                self.append_event(
                    "consent.granted",
                    request.actor.clone(),
                    json!({
                        "consent_id": consent_id,
                        "subject_id": subject,
                        "grantee_id": grantee,
                        "scope": scope,
                        "purpose": purpose,
                        "valid_until": valid_until.to_rfc3339(),
                    }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "consent_id": consent_id, "status": "active" }),
                )
            }
            "consent.revoke" => {
                let Some(id_raw) = request.payload.get("consent_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.consent_id is required");
                };
                let consent_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid consent_id"),
                };
                if !self.consents().iter().any(|c| c.id == consent_id) {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown consent {consent_id}"),
                    );
                }
                self.append_event(
                    "consent.revoked",
                    request.actor.clone(),
                    json!({ "consent_id": consent_id }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "revoked": true, "consent_id": consent_id }),
                )
            }
            "consent.get" => {
                let Some(id_raw) = request.payload.get("consent_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.consent_id is required");
                };
                let consent_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid consent_id"),
                };
                match self.consents().into_iter().find(|c| c.id == consent_id) {
                    Some(consent) => ResponseEnvelope::ok(request, json!({ "consent": consent })),
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("unknown consent {consent_id}"),
                    ),
                }
            }
            "consent.list" => {
                let subject = request
                    .payload
                    .get("subject_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok());
                let consents = match subject {
                    Some(subject) => self
                        .consents()
                        .into_iter()
                        .filter(|c| c.subject == subject)
                        .collect(),
                    None => self.consents(),
                };
                ResponseEnvelope::ok(request, json!({ "consents": consents }))
            }
            "consent.check" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let Some(grantee_raw) = request.payload.get("grantee_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.grantee_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let grantee = match IdentityId::parse(grantee_raw) {
                    Ok(grantee) => grantee,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let scope = request
                    .payload
                    .get("scope")
                    .and_then(Value::as_str)
                    .unwrap_or("*");
                let now = Utc::now();
                let allowed = self.consents().iter().any(|c| {
                    c.subject == subject
                        && c.grantee == grantee
                        && c.is_active(now)
                        && c.covers(scope)
                });
                ResponseEnvelope::ok(request, json!({ "allowed": allowed }))
            }
            "wallet.list" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                ResponseEnvelope::ok(
                    request,
                    json!({ "credentials": self.credentials_for(&subject) }),
                )
            }
            "wallet.disclose" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if let Some(delegate_raw) =
                    request.payload.get("delegate_id").and_then(Value::as_str)
                {
                    let delegate = match IdentityId::parse(delegate_raw) {
                        Ok(delegate) => delegate,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if !self.delegated(&subject, &delegate, "wallet") {
                        return ResponseEnvelope::rejected(
                            request,
                            "no active delegation for wallet",
                        );
                    }
                }
                let Some(credential_id) =
                    request.payload.get("credential_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.credential_id is required",
                    );
                };
                let fields: Vec<String> = request
                    .payload
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if fields.is_empty() {
                    return ResponseEnvelope::rejected(request, "payload.fields is required");
                }
                let revoked = self.revoked_credential_ids();
                let Some(credential) = self.issued_credentials().into_iter().find(|c| {
                    c.credential.subject == subject
                        && c.credential.id == credential_id
                        && !revoked.contains(&c.credential.id)
                }) else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("credential {credential_id} not found or revoked"),
                    );
                };
                let mut claims = serde_json::Map::new();
                for field in &fields {
                    if let Some(value) = credential.credential.claims.get(field) {
                        claims.insert(field.clone(), value.clone());
                    }
                }
                let disclosure = Disclosure {
                    subject: subject.clone(),
                    credential_id: credential_id.to_string(),
                    claims: Value::Object(claims),
                    issued_at: Utc::now(),
                };
                let signed = SignedDisclosure::issue(
                    disclosure,
                    self.issuance_keys
                        .last()
                        .expect("at least one issuance key"),
                );
                self.append_event(
                    "credential.disclosed",
                    request.actor.clone(),
                    json!({ "subject": subject, "credential_id": credential_id, "fields": fields }),
                );
                ResponseEnvelope::ok(request, json!({ "disclosure": signed }))
            }
            "wallet.verify" => {
                let Some(value) = request.payload.get("disclosure") else {
                    return ResponseEnvelope::rejected(request, "payload.disclosure is required");
                };
                match serde_json::from_value::<SignedDisclosure>(value.clone()) {
                    Ok(signed) => {
                        let verified = self
                            .issuance_keys
                            .iter()
                            .any(|key| signed.verify(&key.verifying_key()));
                        ResponseEnvelope::ok(request, json!({ "verified": verified }))
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("invalid disclosure: {err}"))
                    }
                }
            }
            "totp.enroll" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                let secret = otp::generate_secret();
                let secret_base32 = otp::base32_encode(&secret);
                let otpauth_uri =
                    otp::otpauth_uri("E-Government", &subject.to_string(), &secret_base32);
                self.totp_secrets.insert(subject.clone(), secret);
                self.append_event(
                    "totp.enrolled",
                    request.actor.clone(),
                    json!({ "subject": subject }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "enrolled": true, "secret": secret_base32, "otpauth_uri": otpauth_uri }),
                )
            }
            "totp.verify" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(code) = request.payload.get("code").and_then(Value::as_u64) else {
                    return ResponseEnvelope::rejected(request, "payload.code is required");
                };
                let now = Utc::now().timestamp().max(0) as u64;
                let valid = self.totp_secrets.get(&subject).is_some_and(|secret| {
                    otp::verify_totp(secret, code as u32, now, otp::STEP_SECS, otp::DIGITS, 1)
                });
                self.append_event(
                    if valid {
                        "totp.verified"
                    } else {
                        "totp.rejected"
                    },
                    request.actor.clone(),
                    json!({ "subject": subject }),
                );
                ResponseEnvelope::ok(request, json!({ "valid": valid }))
            }
            "notification.send" => {
                let Some(channel_raw) = request.payload.get("channel").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.channel is required");
                };
                let channel = match channel_raw {
                    "sms" => Channel::Sms,
                    "email" => Channel::Email,
                    "push" => Channel::Push,
                    other => {
                        return ResponseEnvelope::rejected(
                            request,
                            format!("unknown channel: {other}"),
                        );
                    }
                };
                let Some(to) = request.payload.get("to").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.to is required");
                };
                let message = request
                    .payload
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let notification = Notification {
                    to: to.to_string(),
                    channel,
                    message: message.to_string(),
                };
                match self.notifier.send(&notification) {
                    Ok(()) => {
                        self.append_event(
                            "notification.sent",
                            request.actor.clone(),
                            json!({ "channel": channel, "to": to }),
                        );
                        ResponseEnvelope::ok(request, json!({ "sent": true }))
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("notification failed: {err}"))
                    }
                }
            }
            "payment.initiate" => {
                let Some(payer_raw) = request.payload.get("payer_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.payer_id is required");
                };
                let payer = match IdentityId::parse(payer_raw) {
                    Ok(payer) => payer,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&payer).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown payer {payer}"));
                }
                if let Some(delegate_raw) =
                    request.payload.get("delegate_id").and_then(Value::as_str)
                {
                    let delegate = match IdentityId::parse(delegate_raw) {
                        Ok(delegate) => delegate,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if !self.delegated(&payer, &delegate, "payment") {
                        return ResponseEnvelope::rejected(
                            request,
                            "no active delegation for payment",
                        );
                    }
                }
                let amount = request
                    .payload
                    .get("amount")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if amount <= 0 {
                    return ResponseEnvelope::rejected(request, "amount must be positive");
                }
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                let reference = request
                    .payload
                    .get("reference")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let payer_iban = request
                    .payload
                    .get("iban")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let idempotency_key = request
                    .payload
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Some(key) = idempotency_key.as_deref()
                    && let Some(existing) = self
                        .payments()
                        .into_iter()
                        .find(|p| p.idempotency_key.as_deref() == Some(key))
                {
                    return ResponseEnvelope::ok(
                        request,
                        json!({
                            "payment_id": existing.id,
                            "status": existing.status,
                            "provider_ref": existing.provider_ref,
                            "idempotent": true,
                        }),
                    );
                }
                let payment_id = Uuid::new_v4();
                self.append_event(
                    "payment.initiated",
                    request.actor.clone(),
                    json!({
                        "payment_id": payment_id,
                        "payer_id": payer,
                        "amount": amount,
                        "currency": currency,
                        "reference": reference,
                        "idempotency_key": idempotency_key,
                    }),
                );
                let payment_request = PaymentRequest {
                    amount_minor: amount,
                    currency: currency.clone(),
                    reference: reference.clone(),
                    payer_iban,
                };
                match self.payment_provider.authorize(&payment_request) {
                    Ok(provider_ref) => {
                        self.append_event(
                            "payment.authorized",
                            request.actor.clone(),
                            json!({ "payment_id": payment_id, "provider_ref": provider_ref }),
                        );
                        ResponseEnvelope::ok(
                            request,
                            json!({ "payment_id": payment_id, "status": "authorized", "provider_ref": provider_ref }),
                        )
                    }
                    Err(reason) => {
                        self.append_event(
                            "payment.failed",
                            request.actor.clone(),
                            json!({ "payment_id": payment_id, "reason": reason }),
                        );
                        ResponseEnvelope::ok(
                            request,
                            json!({ "payment_id": payment_id, "status": "failed", "reason": reason }),
                        )
                    }
                }
            }
            "payment.settle" => {
                let Some(id_raw) = request.payload.get("payment_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.payment_id is required");
                };
                let payment_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid payment_id"),
                };
                let Some(payment) = self.payments().into_iter().find(|p| p.id == payment_id) else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown payment {payment_id}"),
                    );
                };
                if !payment.status.can_transition_to(PaymentStatus::Settled) {
                    return ResponseEnvelope::rejected(
                        request,
                        format!("cannot settle a {} payment", payment.status.as_str()),
                    );
                }
                self.append_event(
                    "payment.settled",
                    request.actor.clone(),
                    json!({ "payment_id": payment_id }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "payment_id": payment_id, "status": "settled" }),
                )
            }
            "payment.refund" => {
                let Some(id_raw) = request.payload.get("payment_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.payment_id is required");
                };
                let payment_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid payment_id"),
                };
                let Some(payment) = self.payments().into_iter().find(|p| p.id == payment_id) else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown payment {payment_id}"),
                    );
                };
                if !payment.status.can_transition_to(PaymentStatus::Refunded) {
                    return ResponseEnvelope::rejected(
                        request,
                        format!("cannot refund a {} payment", payment.status.as_str()),
                    );
                }
                self.append_event(
                    "payment.refunded",
                    request.actor.clone(),
                    json!({ "payment_id": payment_id }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "payment_id": payment_id, "status": "refunded" }),
                )
            }
            "payment.get" => {
                let Some(id_raw) = request.payload.get("payment_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.payment_id is required");
                };
                let payment_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid payment_id"),
                };
                match self.payments().into_iter().find(|p| p.id == payment_id) {
                    Some(payment) => ResponseEnvelope::ok(request, json!({ "payment": payment })),
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("unknown payment {payment_id}"),
                    ),
                }
            }
            "payment.list" => ResponseEnvelope::ok(request, json!({ "payments": self.payments() })),
            "key.rotate" => {
                let new_key = EventLog::generate_key();
                let public_hex = hex::encode(new_key.verifying_key().to_bytes());
                self.issuance_keys.push(new_key);
                if let Some(db) = &self.events_db {
                    let passphrase = key::passphrase();
                    let seeds: Vec<[u8; 32]> =
                        self.issuance_keys.iter().map(|k| k.to_bytes()).collect();
                    if let Err(err) = db.save_issuance_seeds(&seeds, &passphrase) {
                        tracing::error!(%err, "failed to persist issuance keys");
                        return ResponseEnvelope::rejected(
                            request,
                            format!("failed to persist rotated key: {err}"),
                        );
                    }
                }
                self.append_event(
                    "key.rotated",
                    request.actor.clone(),
                    json!({ "issuance_public_key": public_hex }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "rotated": true, "issuance_keys": self.issuance_keys.len() }),
                )
            }
            "service.register" => {
                let Some(owner_raw) = request.payload.get("owner_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.owner_id is required");
                };
                let owner = match IdentityId::parse(owner_raw) {
                    Ok(owner) => owner,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&owner).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown owner {owner}"));
                }
                let Some(name) = request.payload.get("name").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.name is required");
                };
                let description = request
                    .payload
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let endpoint = request
                    .payload
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let version = request
                    .payload
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("1.0")
                    .to_string();
                let service_id = Uuid::new_v4();
                self.append_event(
                    "service.registered",
                    request.actor.clone(),
                    json!({
                        "service_id": service_id,
                        "owner_id": owner,
                        "name": name,
                        "description": description,
                        "endpoint": endpoint,
                        "version": version,
                    }),
                );
                ResponseEnvelope::ok(request, json!({ "service_id": service_id }))
            }
            "service.list" => {
                let owner = request
                    .payload
                    .get("owner_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok());
                let services = match owner {
                    Some(owner) => Service::project(self.log.events())
                        .into_iter()
                        .filter(|s| s.owner == owner)
                        .collect(),
                    None => Service::project(self.log.events()),
                };
                ResponseEnvelope::ok(request, json!({ "services": services }))
            }
            "service.get" => {
                let Some(id_raw) = request.payload.get("service_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.service_id is required");
                };
                let service_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid service_id"),
                };
                match Service::project(self.log.events())
                    .into_iter()
                    .find(|s| s.id == service_id)
                {
                    Some(service) => ResponseEnvelope::ok(request, json!({ "service": service })),
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("unknown service {service_id}"),
                    ),
                }
            }
            "service.discover" => {
                let query = request
                    .payload
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase();
                let services: Vec<Service> = Service::project(self.log.events())
                    .into_iter()
                    .filter(|s| {
                        query.is_empty()
                            || s.name.to_lowercase().contains(&query)
                            || s.description.to_lowercase().contains(&query)
                    })
                    .collect();
                ResponseEnvelope::ok(request, json!({ "services": services }))
            }
            "document.sign" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                let Some(content) = request.payload.get("content").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.content is required");
                };
                let hash = SignedDocument::hash_content(content);
                let document_id = Uuid::new_v4();
                self.append_event(
                    "document.signed",
                    request.actor.clone(),
                    json!({ "document_id": document_id, "subject_id": subject, "hash": hash }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "document_id": document_id, "hash": hash, "signed_at": Utc::now() }),
                )
            }
            "document.verify" => {
                let Some(id_raw) = request.payload.get("document_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.document_id is required");
                };
                let document_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid document_id"),
                };
                match SignedDocument::project(self.log.events())
                    .into_iter()
                    .find(|d| d.document_id == document_id)
                {
                    Some(document) => ResponseEnvelope::ok(
                        request,
                        json!({ "document": document, "chain_ok": self.log.verify().is_ok() }),
                    ),
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("unknown document {document_id}"),
                    ),
                }
            }
            "payment.reconcile" => {
                let payments = self.payments();
                let open_count = payments
                    .iter()
                    .filter(|p| p.status == PaymentStatus::Authorized)
                    .count();
                let open_minor = payments
                    .iter()
                    .filter(|p| p.status == PaymentStatus::Authorized)
                    .map(|p| p.amount)
                    .sum::<i64>();
                let summary = json!({
                    "total": payments.len(),
                    "initiated": payments.iter().filter(|p| p.status == PaymentStatus::Initiated).count(),
                    "authorized": payments.iter().filter(|p| p.status == PaymentStatus::Authorized).count(),
                    "settled": payments.iter().filter(|p| p.status == PaymentStatus::Settled).count(),
                    "refunded": payments.iter().filter(|p| p.status == PaymentStatus::Refunded).count(),
                    "failed": payments.iter().filter(|p| p.status == PaymentStatus::Failed).count(),
                    "open": open_count,
                    "open_minor": open_minor,
                    "settled_minor": payments.iter().filter(|p| p.status == PaymentStatus::Settled).map(|p| p.amount).sum::<i64>(),
                    "refunded_minor": payments.iter().filter(|p| p.status == PaymentStatus::Refunded).map(|p| p.amount).sum::<i64>(),
                });
                ResponseEnvelope::ok(request, json!({ "summary": summary, "payments": payments }))
            }
            "payment.export" => {
                let payments = self.payments();
                let mut csv = String::from(
                    "id,payer,amount,currency,status,provider_ref,reference,idempotency_key,created_at\n",
                );
                for payment in &payments {
                    csv.push_str(&format!(
                        "{},{},{},{},{},{},{},{},{}\n",
                        payment.id,
                        payment.payer,
                        payment.amount,
                        payment.currency,
                        payment.status.as_str(),
                        payment.provider_ref.as_deref().unwrap_or(""),
                        payment.reference.as_deref().unwrap_or(""),
                        payment.idempotency_key.as_deref().unwrap_or(""),
                        payment.created_at.to_rfc3339(),
                    ));
                }
                ResponseEnvelope::ok(request, json!({ "csv": csv }))
            }
            "data.exchange" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let Some(grantee_raw) = request.payload.get("grantee_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.grantee_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let grantee = match IdentityId::parse(grantee_raw) {
                    Ok(grantee) => grantee,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let mut signer = grantee.clone();
                if let Some(delegate_raw) =
                    request.payload.get("delegate_id").and_then(Value::as_str)
                {
                    let delegate = match IdentityId::parse(delegate_raw) {
                        Ok(delegate) => delegate,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if !self.delegated(&grantee, &delegate, "data.exchange") {
                        return ResponseEnvelope::rejected(
                            request,
                            "no active delegation for data exchange",
                        );
                    }
                    signer = delegate;
                }
                let Some(scope) = request.payload.get("scope").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.scope is required");
                };
                if let Some(signature_hex) =
                    request.payload.get("signature_hex").and_then(Value::as_str)
                {
                    use ed25519_dalek::Verifier;
                    use sha2::{Digest, Sha256};

                    let Some(key) = self.citizen_public_key(&signer) else {
                        return ResponseEnvelope::rejected(
                            request,
                            "no enrolled key for requester",
                        );
                    };
                    let Ok(sig_bytes) = hex::decode(signature_hex) else {
                        return ResponseEnvelope::rejected(request, "invalid signature hex");
                    };
                    let Ok(signature) = ed25519_dalek::Signature::from_slice(&sig_bytes) else {
                        return ResponseEnvelope::rejected(request, "invalid signature length");
                    };
                    let message = format!("{subject}|{grantee}|{scope}");
                    let digest = Sha256::digest(message.as_bytes());
                    if key.verify(&digest, &signature).is_err() {
                        return ResponseEnvelope::rejected(request, "invalid request signature");
                    }
                }
                let now = Utc::now();
                let allowed = self.consents().iter().any(|c| {
                    c.subject == subject
                        && c.grantee == grantee
                        && c.is_active(now)
                        && c.covers(scope)
                });
                if !allowed {
                    return ResponseEnvelope::rejected(request, "no active consent for this scope");
                }
                let value = if scope == "name" {
                    self.identities
                        .get(&subject)
                        .map(|identity| json!(identity.display_name))
                } else {
                    self.issued_credentials()
                        .into_iter()
                        .find(|c| c.credential.subject == subject)
                        .and_then(|c| c.credential.claims.get(scope).cloned())
                };
                match value {
                    Some(value) => {
                        let response = DataResponse {
                            subject: subject.clone(),
                            grantee: grantee.clone(),
                            scope: scope.to_string(),
                            value,
                            issued_at: Utc::now(),
                        };
                        let signed = SignedDataResponse::issue(
                            response,
                            self.issuance_keys
                                .last()
                                .expect("at least one issuance key"),
                        );
                        ResponseEnvelope::ok(
                            request,
                            json!({ "granted": true, "response": signed }),
                        )
                    }
                    None => ResponseEnvelope::not_found(
                        request,
                        format!("no data available for scope {scope}"),
                    ),
                }
            }
            "document.timestamp" => {
                let Some(id_raw) = request.payload.get("document_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.document_id is required");
                };
                let document_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid document_id"),
                };
                let Some(document) = SignedDocument::project(self.log.events())
                    .into_iter()
                    .find(|d| d.document_id == document_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown document {document_id}"),
                    );
                };
                let token = TimestampToken {
                    hash: document.hash,
                    timestamped_at: Utc::now(),
                };
                let signed = SignedTimestamp::issue(
                    token,
                    self.issuance_keys
                        .last()
                        .expect("at least one issuance key"),
                );
                ResponseEnvelope::ok(request, json!({ "timestamp": signed }))
            }
            "document.verify_timestamp" => {
                let Some(value) = request.payload.get("timestamp") else {
                    return ResponseEnvelope::rejected(request, "payload.timestamp is required");
                };
                match serde_json::from_value::<SignedTimestamp>(value.clone()) {
                    Ok(signed) => {
                        let verified = self
                            .issuance_keys
                            .iter()
                            .any(|key| signed.verify(&key.verifying_key()));
                        ResponseEnvelope::ok(request, json!({ "verified": verified }))
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("invalid timestamp: {err}"))
                    }
                }
            }
            "delegation.grant" => {
                let principal = if let Some(raw) =
                    request.payload.get("principal_id").and_then(Value::as_str)
                {
                    match IdentityId::parse(raw) {
                        Ok(principal) => principal,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    }
                } else if let Some(key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                {
                    IdentityId::derive(key)
                } else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.principal_id or payload.registry_key is required",
                    );
                };
                let Some(delegate_raw) = request.payload.get("delegate_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.delegate_id is required");
                };
                let delegate = match IdentityId::parse(delegate_raw) {
                    Ok(delegate) => delegate,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&principal).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown principal {principal}"),
                    );
                }
                if self.identities.get(&delegate).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown delegate {delegate}"),
                    );
                }
                let scope: Vec<String> = request
                    .payload
                    .get("scope")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if scope.is_empty() {
                    return ResponseEnvelope::rejected(request, "payload.scope is required");
                }
                let valid_until = request
                    .payload
                    .get("valid_until")
                    .and_then(Value::as_str)
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|| Utc::now() + chrono::Duration::days(30));
                let delegation_id = Uuid::new_v4();
                self.append_event(
                    "delegation.granted",
                    request.actor.clone(),
                    json!({
                        "delegation_id": delegation_id,
                        "principal_id": principal,
                        "delegate_id": delegate,
                        "scope": scope,
                        "valid_until": valid_until.to_rfc3339(),
                    }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "delegation_id": delegation_id, "status": "active" }),
                )
            }
            "delegation.revoke" => {
                let Some(id_raw) = request.payload.get("delegation_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.delegation_id is required",
                    );
                };
                let delegation_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid delegation_id"),
                };
                if !Delegation::project(self.log.events(), Utc::now())
                    .iter()
                    .any(|d| d.id == delegation_id)
                {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown delegation {delegation_id}"),
                    );
                }
                self.append_event(
                    "delegation.revoked",
                    request.actor.clone(),
                    json!({ "delegation_id": delegation_id }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "revoked": true, "delegation_id": delegation_id }),
                )
            }
            "delegation.list" => {
                let principal = request
                    .payload
                    .get("principal_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok());
                let delegations = match principal {
                    Some(principal) => Delegation::project(self.log.events(), Utc::now())
                        .into_iter()
                        .filter(|d| d.principal == principal)
                        .collect(),
                    None => Delegation::project(self.log.events(), Utc::now()),
                };
                ResponseEnvelope::ok(request, json!({ "delegations": delegations }))
            }
            "delegation.check" => {
                let Some(principal_raw) =
                    request.payload.get("principal_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.principal_id is required");
                };
                let Some(delegate_raw) = request.payload.get("delegate_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.delegate_id is required");
                };
                let principal = match IdentityId::parse(principal_raw) {
                    Ok(principal) => principal,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let delegate = match IdentityId::parse(delegate_raw) {
                    Ok(delegate) => delegate,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let scope = request
                    .payload
                    .get("scope")
                    .and_then(Value::as_str)
                    .unwrap_or("*");
                let now = Utc::now();
                let allowed = Delegation::project(self.log.events(), now).iter().any(|d| {
                    d.principal == principal
                        && d.delegate == delegate
                        && d.is_active(now)
                        && d.covers(scope)
                });
                ResponseEnvelope::ok(request, json!({ "allowed": allowed }))
            }
            "lifeevent.birth" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let Some(display_name) =
                    request.payload.get("display_name").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.display_name is required");
                };
                let parent = request
                    .payload
                    .get("parent_registry_key")
                    .and_then(Value::as_str)
                    .map(IdentityId::derive);
                let subject = IdentityId::derive(registry_key);
                if self.identities.get(&subject).is_some() {
                    return ResponseEnvelope::rejected(request, "identity already exists");
                }
                match self.register_identity(registry_key, display_name, &request.actor) {
                    Ok(_) => {
                        let issuer = IdentityId::parse(ISSUER_DID).expect("static issuer DID");
                        let claims = json!({ "name": display_name, "parent": parent });
                        let credential =
                            Credential::new(issuer, subject.clone(), "BirthCertificate", claims);
                        let signed = SignedCredential::issue(
                            credential,
                            self.issuance_keys
                                .last()
                                .expect("at least one issuance key"),
                        );
                        self.append_event(
                            "certificate.issued",
                            request.actor.clone(),
                            json!({ "credential": signed.clone(), "subject": subject }),
                        );
                        ResponseEnvelope::ok(
                            request,
                            json!({ "identity": subject, "credential": signed }),
                        )
                    }
                    Err(err) => ResponseEnvelope::rejected(request, err.to_string()),
                }
            }
            "document.rfc3161" => {
                use base64::Engine as _;
                use base64::engine::general_purpose::STANDARD;

                let Some(id_raw) = request.payload.get("document_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.document_id is required");
                };
                let document_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid document_id"),
                };
                let Some(document) = SignedDocument::project(self.log.events())
                    .into_iter()
                    .find(|d| d.document_id == document_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown document {document_id}"),
                    );
                };
                let Ok(hash_bytes) = hex::decode(&document.hash) else {
                    return ResponseEnvelope::rejected(request, "document hash is not hex");
                };
                let request_der = egov_core::timestamp::build_timestamp_request_der(&hash_bytes);
                let Some(tsa_url) = std::env::var("TSA_URL").ok() else {
                    return ResponseEnvelope::rejected(request, "TSA_URL not configured");
                };
                match ureq::post(&tsa_url)
                    .set("Content-Type", "application/timestamp-query")
                    .send_bytes(&request_der)
                {
                    Ok(response) => {
                        if response.status() >= 400 {
                            return ResponseEnvelope::rejected(
                                request,
                                format!("TSA rejected: {}", response.status()),
                            );
                        }
                        let mut body = Vec::new();
                        if std::io::Read::read_to_end(&mut response.into_reader(), &mut body)
                            .is_err()
                        {
                            return ResponseEnvelope::rejected(
                                request,
                                "failed to read TSA response",
                            );
                        }
                        let status = egov_core::timestamp::parse_timestamp_response_status(&body);
                        ResponseEnvelope::ok(
                            request,
                            json!({
                                "timestamp_response_b64": STANDARD.encode(body),
                                "status": status,
                            }),
                        )
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("TSA transport error: {err}"))
                    }
                }
            }
            "lifeevent.marriage" => {
                let Some(a_key) = request.payload.get("spouse_a").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.spouse_a is required");
                };
                let Some(b_key) = request.payload.get("spouse_b").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.spouse_b is required");
                };
                let a = IdentityId::derive(a_key);
                let b = IdentityId::derive(b_key);
                for (key, subject) in [(a_key, &a), (b_key, &b)] {
                    if self.identities.get(subject).is_none()
                        && let Err(err) = self.register_identity(key, key, &request.actor)
                    {
                        return ResponseEnvelope::rejected(request, err.to_string());
                    }
                }
                let credential = self.issue_credential(
                    a.clone(),
                    "MarriageCertificate",
                    json!({ "spouse": b }),
                    &request.actor,
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "spouse_a": a, "spouse_b": b, "credential": credential }),
                )
            }
            "lifeevent.relocation" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let Some(new_address) = request.payload.get("new_address").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.new_address is required");
                };
                let subject = IdentityId::derive(registry_key);
                if self.identities.get(&subject).is_none()
                    && let Err(err) =
                        self.register_identity(registry_key, registry_key, &request.actor)
                {
                    return ResponseEnvelope::rejected(request, err.to_string());
                }
                let credential = self.issue_credential(
                    subject.clone(),
                    "ResidenceCertificate",
                    json!({ "address": new_address }),
                    &request.actor,
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "identity": subject, "credential": credential }),
                )
            }
            "lifeevent.death" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let subject = IdentityId::derive(registry_key);
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                self.append_event(
                    "lifeevent.death",
                    request.actor.clone(),
                    json!({ "subject_id": subject }),
                );
                let credential_ids: Vec<String> = self
                    .issued_credentials()
                    .into_iter()
                    .filter(|c| c.credential.subject == subject)
                    .map(|c| c.credential.id.clone())
                    .collect();
                for id in &credential_ids {
                    self.append_event(
                        "certificate.revoked",
                        request.actor.clone(),
                        json!({ "credential_id": id, "reason": "deceased" }),
                    );
                }
                ResponseEnvelope::ok(
                    request,
                    json!({ "recorded": true, "revoked_credentials": credential_ids.len() }),
                )
            }
            "lifeevent.retirement" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let subject = IdentityId::derive(registry_key);
                if self.identities.get(&subject).is_none()
                    && let Err(err) =
                        self.register_identity(registry_key, registry_key, &request.actor)
                {
                    return ResponseEnvelope::rejected(request, err.to_string());
                }
                let credential = self.issue_credential(
                    subject.clone(),
                    "RetirementCertificate",
                    json!({ "status": "retired" }),
                    &request.actor,
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "identity": subject, "credential": credential }),
                )
            }
            "lifeevent.tax_year" => {
                let Some(registry_key) =
                    request.payload.get("registry_key").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.registry_key is required");
                };
                let Some(year) = request.payload.get("year").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.year is required");
                };
                let subject = IdentityId::derive(registry_key);
                if self.identities.get(&subject).is_none()
                    && let Err(err) =
                        self.register_identity(registry_key, registry_key, &request.actor)
                {
                    return ResponseEnvelope::rejected(request, err.to_string());
                }
                let credential = self.issue_credential(
                    subject.clone(),
                    "TaxStatement",
                    json!({ "year": year, "status": "filed" }),
                    &request.actor,
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "identity": subject, "credential": credential }),
                )
            }
            "key.enroll" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&subject).is_none() {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown subject {subject}"),
                    );
                }
                let Some(public_key_hex) = request
                    .payload
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.public_key_hex is required",
                    );
                };
                let valid = hex::decode(public_key_hex)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
                    .is_some();
                if !valid {
                    return ResponseEnvelope::rejected(request, "invalid Ed25519 public key");
                }
                self.append_event(
                    "key.enrolled",
                    request.actor.clone(),
                    json!({ "subject_id": subject, "public_key_hex": public_key_hex }),
                );
                ResponseEnvelope::ok(request, json!({ "enrolled": true, "subject": subject }))
            }
            "document.sign_self" => {
                use ed25519_dalek::Verifier;
                use sha2::{Digest, Sha256};

                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(content) = request.payload.get("content").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.content is required");
                };
                let Some(signature_hex) =
                    request.payload.get("signature_hex").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.signature_hex is required",
                    );
                };
                let Some(verifying_key) = self.citizen_public_key(&subject) else {
                    return ResponseEnvelope::rejected(request, "no enrolled key for subject");
                };
                let Ok(sig_bytes) = hex::decode(signature_hex) else {
                    return ResponseEnvelope::rejected(request, "invalid signature hex");
                };
                let Ok(signature) = ed25519_dalek::Signature::from_slice(&sig_bytes) else {
                    return ResponseEnvelope::rejected(request, "invalid signature length");
                };
                let digest = Sha256::digest(content.as_bytes());
                if verifying_key.verify(&digest, &signature).is_err() {
                    return ResponseEnvelope::rejected(request, "signature verification failed");
                }
                let hash = hex::encode(digest);
                let document_id = Uuid::new_v4();
                self.append_event(
                    "document.signed",
                    request.actor.clone(),
                    json!({ "document_id": document_id, "subject_id": subject, "hash": hash }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "document_id": document_id, "hash": hash, "signed_at": Utc::now() }),
                )
            }
            "payment.transfer" => {
                let Some(from_raw) = request.payload.get("from_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.from_id is required");
                };
                let Some(to_raw) = request.payload.get("to_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.to_id is required");
                };
                let from = match IdentityId::parse(from_raw) {
                    Ok(from) => from,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let to = match IdentityId::parse(to_raw) {
                    Ok(to) => to,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&from).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown sender {from}"));
                }
                if self.identities.get(&to).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown recipient {to}"));
                }
                let amount = request
                    .payload
                    .get("amount")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if amount <= 0 {
                    return ResponseEnvelope::rejected(request, "amount must be positive");
                }
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                if balance(self.log.events(), &from, &currency) < amount {
                    return ResponseEnvelope::rejected(request, "insufficient balance");
                }
                let transfer_id = Uuid::new_v4();
                self.append_event(
                    "ledger.debit",
                    request.actor.clone(),
                    json!({ "party_id": from, "amount": amount, "currency": currency }),
                );
                self.append_event(
                    "ledger.credit",
                    request.actor.clone(),
                    json!({ "party_id": to, "amount": amount, "currency": currency }),
                );
                self.append_event(
                    "transfer.executed",
                    request.actor.clone(),
                    json!({ "transfer_id": transfer_id, "from_id": from, "to_id": to, "amount": amount, "currency": currency }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "transfer_id": transfer_id, "status": "executed" }),
                )
            }
            "transfer.list" => ResponseEnvelope::ok(
                request,
                json!({ "transfers": Transfer::project(self.log.events()) }),
            ),
            "data.verify" => {
                let Some(value) = request.payload.get("response") else {
                    return ResponseEnvelope::rejected(request, "payload.response is required");
                };
                match serde_json::from_value::<SignedDataResponse>(value.clone()) {
                    Ok(signed) => {
                        let verified = self
                            .issuance_keys
                            .iter()
                            .any(|key| signed.verify(&key.verifying_key()));
                        ResponseEnvelope::ok(request, json!({ "verified": verified }))
                    }
                    Err(err) => {
                        ResponseEnvelope::rejected(request, format!("invalid data response: {err}"))
                    }
                }
            }
            "key.revoke" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(public_key_hex) = request
                    .payload
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.public_key_hex is required",
                    );
                };
                self.append_event(
                    "key.revoked",
                    request.actor.clone(),
                    json!({ "subject_id": subject, "public_key_hex": public_key_hex }),
                );
                ResponseEnvelope::ok(request, json!({ "revoked": true, "subject": subject }))
            }
            "key.rotate_citizen" => {
                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(new_public_key_hex) = request
                    .payload
                    .get("new_public_key_hex")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.new_public_key_hex is required",
                    );
                };
                let valid = hex::decode(new_public_key_hex)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
                    .is_some();
                if !valid {
                    return ResponseEnvelope::rejected(request, "invalid Ed25519 public key");
                }
                if let Some(old_key) = self.citizen_public_key(&subject) {
                    let old_hex = hex::encode(old_key.to_bytes());
                    self.append_event(
                        "key.revoked",
                        request.actor.clone(),
                        json!({ "subject_id": subject, "public_key_hex": old_hex }),
                    );
                }
                self.append_event(
                    "key.enrolled",
                    request.actor.clone(),
                    json!({ "subject_id": subject, "public_key_hex": new_public_key_hex }),
                );
                ResponseEnvelope::ok(request, json!({ "rotated": true, "subject": subject }))
            }
            "payment.split" => {
                let Some(from_raw) = request.payload.get("from_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.from_id is required");
                };
                let from = match IdentityId::parse(from_raw) {
                    Ok(from) => from,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&from).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown sender {from}"));
                }
                let Some(recipients) = request.payload.get("recipients").and_then(Value::as_array)
                else {
                    return ResponseEnvelope::rejected(request, "payload.recipients is required");
                };
                if recipients.is_empty() {
                    return ResponseEnvelope::rejected(request, "recipients must not be empty");
                }
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                let total: i64 = recipients
                    .iter()
                    .map(|r| r.get("amount").and_then(Value::as_i64).unwrap_or(0))
                    .sum();
                if total <= 0 {
                    return ResponseEnvelope::rejected(request, "total must be positive");
                }
                if balance(self.log.events(), &from, &currency) < total {
                    return ResponseEnvelope::rejected(request, "insufficient balance");
                }
                self.append_event(
                    "ledger.debit",
                    request.actor.clone(),
                    json!({ "party_id": from, "amount": total, "currency": currency }),
                );
                let mut transfer_ids = Vec::new();
                for recipient in recipients {
                    let Some(to_raw) = recipient.get("to_id").and_then(Value::as_str) else {
                        return ResponseEnvelope::rejected(request, "recipient.to_id is required");
                    };
                    let to = match IdentityId::parse(to_raw) {
                        Ok(to) => to,
                        Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                    };
                    if self.identities.get(&to).is_none() {
                        return ResponseEnvelope::not_found(
                            request,
                            format!("unknown recipient {to}"),
                        );
                    }
                    let amount = recipient.get("amount").and_then(Value::as_i64).unwrap_or(0);
                    if amount <= 0 {
                        return ResponseEnvelope::rejected(request, "amount must be positive");
                    }
                    let transfer_id = Uuid::new_v4();
                    self.append_event(
                        "ledger.credit",
                        request.actor.clone(),
                        json!({ "party_id": to, "amount": amount, "currency": currency }),
                    );
                    self.append_event(
                        "transfer.executed",
                        request.actor.clone(),
                        json!({ "transfer_id": transfer_id, "from_id": from, "to_id": to, "amount": amount, "currency": currency }),
                    );
                    transfer_ids.push(transfer_id);
                }
                ResponseEnvelope::ok(
                    request,
                    json!({ "transfer_ids": transfer_ids, "status": "executed" }),
                )
            }
            "payment.credit" => {
                let Some(to_raw) = request.payload.get("to_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.to_id is required");
                };
                let to = match IdentityId::parse(to_raw) {
                    Ok(to) => to,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&to).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown party {to}"));
                }
                let amount = request
                    .payload
                    .get("amount")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if amount <= 0 {
                    return ResponseEnvelope::rejected(request, "amount must be positive");
                }
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                self.append_event(
                    "ledger.credit",
                    request.actor.clone(),
                    json!({ "party_id": to, "amount": amount, "currency": currency }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "credited": true, "party": to, "balance": balance(self.log.events(), &to, &currency) }),
                )
            }
            "ledger.balance" => {
                let Some(party_raw) = request.payload.get("party_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.party_id is required");
                };
                let party = match IdentityId::parse(party_raw) {
                    Ok(party) => party,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR");
                ResponseEnvelope::ok(
                    request,
                    json!({
                        "party": party,
                        "currency": currency,
                        "balance": balance(self.log.events(), &party, currency),
                        "reserved": egov_core::payment::reserved_amount(self.log.events(), &party, currency),
                        "available": available_balance(self.log.events(), &party, currency),
                    }),
                )
            }
            "document.qr" => {
                use base64::Engine as _;
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;

                let Some(id_raw) = request.payload.get("document_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.document_id is required");
                };
                let document_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid document_id"),
                };
                let Some(document) = SignedDocument::project(self.log.events())
                    .into_iter()
                    .find(|d| d.document_id == document_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown document {document_id}"),
                    );
                };
                let payload = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({
                        "document_id": document_id,
                        "hash": document.hash,
                        "signed_at": document.signed_at,
                    }))
                    .expect("serializable"),
                );
                let qr = qrcode::QrCode::new(payload.as_bytes())
                    .map(|code| code.render::<qrcode::render::svg::Color>().build())
                    .unwrap_or_default();
                ResponseEnvelope::ok(request, json!({ "qr": qr, "payload": payload }))
            }
            "wallet.qr" => {
                use base64::Engine as _;
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;

                let Some(subject_raw) = request.payload.get("subject_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.subject_id is required");
                };
                let subject = match IdentityId::parse(subject_raw) {
                    Ok(subject) => subject,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(credential_id) =
                    request.payload.get("credential_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.credential_id is required",
                    );
                };
                let revoked = self.revoked_credential_ids();
                let Some(credential) = self.issued_credentials().into_iter().find(|c| {
                    c.credential.subject == subject
                        && c.credential.id == credential_id
                        && !revoked.contains(&c.credential.id)
                }) else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("credential {credential_id} not found or revoked"),
                    );
                };
                let payload =
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&credential).expect("serializable"));
                let qr = qrcode::QrCode::new(payload.as_bytes())
                    .map(|code| code.render::<qrcode::render::svg::Color>().build())
                    .unwrap_or_default();
                ResponseEnvelope::ok(request, json!({ "qr": qr, "payload": payload }))
            }
            "payment.reserve" => {
                let Some(party_raw) = request.payload.get("party_id").and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(request, "payload.party_id is required");
                };
                let party = match IdentityId::parse(party_raw) {
                    Ok(party) => party,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                if self.identities.get(&party).is_none() {
                    return ResponseEnvelope::not_found(request, format!("unknown party {party}"));
                }
                let amount = request
                    .payload
                    .get("amount")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if amount <= 0 {
                    return ResponseEnvelope::rejected(request, "amount must be positive");
                }
                let currency = request
                    .payload
                    .get("currency")
                    .and_then(Value::as_str)
                    .unwrap_or("EUR")
                    .to_string();
                if available_balance(self.log.events(), &party, &currency) < amount {
                    return ResponseEnvelope::rejected(request, "insufficient available balance");
                }
                let reservation_id = Uuid::new_v4();
                self.append_event(
                    "ledger.reserve",
                    request.actor.clone(),
                    json!({ "reservation_id": reservation_id, "party_id": party, "amount": amount, "currency": currency }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "reservation_id": reservation_id, "status": "reserved" }),
                )
            }
            "payment.commit" => {
                let Some(id_raw) = request
                    .payload
                    .get("reservation_id")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.reservation_id is required",
                    );
                };
                let reservation_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid reservation_id"),
                };
                let Some(to_raw) = request.payload.get("to_id").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.to_id is required");
                };
                let to = match IdentityId::parse(to_raw) {
                    Ok(to) => to,
                    Err(err) => return ResponseEnvelope::rejected(request, err.to_string()),
                };
                let Some(reservation) = egov_core::payment::reservations(self.log.events())
                    .into_iter()
                    .find(|r| r.id == reservation_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown reservation {reservation_id}"),
                    );
                };
                if reservation.status != egov_core::payment::ReservationStatus::Reserved {
                    return ResponseEnvelope::rejected(request, "reservation not active");
                }
                self.append_event(
                    "ledger.commit",
                    request.actor.clone(),
                    json!({ "reservation_id": reservation_id }),
                );
                self.append_event(
                    "ledger.debit",
                    request.actor.clone(),
                    json!({ "party_id": reservation.party, "amount": reservation.amount, "currency": reservation.currency }),
                );
                self.append_event(
                    "ledger.credit",
                    request.actor.clone(),
                    json!({ "party_id": to, "amount": reservation.amount, "currency": reservation.currency }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "committed": true, "reservation_id": reservation_id }),
                )
            }
            "payment.release" => {
                let Some(id_raw) = request
                    .payload
                    .get("reservation_id")
                    .and_then(Value::as_str)
                else {
                    return ResponseEnvelope::rejected(
                        request,
                        "payload.reservation_id is required",
                    );
                };
                let reservation_id = match Uuid::parse_str(id_raw) {
                    Ok(id) => id,
                    Err(_) => return ResponseEnvelope::rejected(request, "invalid reservation_id"),
                };
                let Some(reservation) = egov_core::payment::reservations(self.log.events())
                    .into_iter()
                    .find(|r| r.id == reservation_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown reservation {reservation_id}"),
                    );
                };
                if reservation.status != egov_core::payment::ReservationStatus::Reserved {
                    return ResponseEnvelope::rejected(request, "reservation not active");
                }
                self.append_event(
                    "ledger.release",
                    request.actor.clone(),
                    json!({ "reservation_id": reservation_id }),
                );
                ResponseEnvelope::ok(
                    request,
                    json!({ "released": true, "reservation_id": reservation_id }),
                )
            }
            "document.verify_qr" => {
                use base64::Engine as _;
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;

                let Some(payload) = request.payload.get("payload").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.payload is required");
                };
                let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload) else {
                    return ResponseEnvelope::rejected(request, "invalid payload");
                };
                let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
                    return ResponseEnvelope::rejected(request, "invalid payload");
                };
                let Some(document_id) = value
                    .get("document_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())
                else {
                    return ResponseEnvelope::rejected(request, "invalid payload");
                };
                let hash = value.get("hash").and_then(Value::as_str);
                let Some(document) = SignedDocument::project(self.log.events())
                    .into_iter()
                    .find(|d| d.document_id == document_id)
                else {
                    return ResponseEnvelope::not_found(
                        request,
                        format!("unknown document {document_id}"),
                    );
                };
                let verified = hash == Some(document.hash.as_str()) && self.log.verify().is_ok();
                ResponseEnvelope::ok(
                    request,
                    json!({ "verified": verified, "document_id": document_id }),
                )
            }
            "wallet.verify_qr" => {
                use base64::Engine as _;
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;

                let Some(payload) = request.payload.get("payload").and_then(Value::as_str) else {
                    return ResponseEnvelope::rejected(request, "payload.payload is required");
                };
                let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload) else {
                    return ResponseEnvelope::rejected(request, "invalid payload");
                };
                let Ok(credential) = serde_json::from_slice::<SignedCredential>(&bytes) else {
                    return ResponseEnvelope::rejected(request, "invalid payload");
                };
                let revoked = self.revoked_credential_ids();
                let signature_valid = self
                    .issuance_keys
                    .iter()
                    .any(|key| credential.verify(&key.verifying_key()));
                ResponseEnvelope::ok(
                    request,
                    json!({ "verified": signature_valid && !revoked.contains(&credential.credential.id) }),
                )
            }
            other => ResponseEnvelope::rejected(request, format!("unknown action: {other}")),
        }
    }

    /// Apply a verified PSP webhook callback: settle or fail a payment.
    pub fn apply_webhook(
        &mut self,
        payment_id: Uuid,
        status: &str,
        provider_ref: Option<String>,
    ) -> Result<(), String> {
        let Some(payment) = self.payments().into_iter().find(|p| p.id == payment_id) else {
            return Err(format!("unknown payment {payment_id}"));
        };
        let actor = payment.payer.clone();
        match status {
            "settled" => {
                if !payment.status.can_transition_to(PaymentStatus::Settled) {
                    return Err(format!(
                        "cannot settle a {} payment",
                        payment.status.as_str()
                    ));
                }
                self.append_event(
                    "payment.settled",
                    actor,
                    json!({ "payment_id": payment_id, "provider_ref": provider_ref }),
                );
                Ok(())
            }
            "failed" => {
                if !payment.status.can_transition_to(PaymentStatus::Failed) {
                    return Err(format!("cannot fail a {} payment", payment.status.as_str()));
                }
                self.append_event("payment.failed", actor, json!({ "payment_id": payment_id }));
                Ok(())
            }
            other => Err(format!("unknown webhook status: {other}")),
        }
    }

    /// Collect all issued credentials (from `certificate.issued` events).
    pub fn issued_credentials(&self) -> Vec<SignedCredential> {
        self.log
            .events()
            .iter()
            .filter(|event| event.body.kind == "certificate.issued")
            .filter_map(|event| event.body.payload.get("credential"))
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect()
    }

    /// Credentials issued to a given subject.
    pub fn credentials_for(&self, subject: &IdentityId) -> Vec<SignedCredential> {
        self.issued_credentials()
            .into_iter()
            .filter(|credential| credential.credential.subject == *subject)
            .collect()
    }

    /// Credential ids that have been revoked (from `certificate.revoked` events).
    pub fn revoked_credential_ids(&self) -> HashSet<String> {
        self.log
            .events()
            .iter()
            .filter(|event| event.body.kind == "certificate.revoked")
            .filter_map(|event| {
                event
                    .body
                    .payload
                    .get("credential_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect()
    }

    /// Indices of revoked credentials within the issuance order.
    pub fn revoked_indices(&self) -> HashSet<usize> {
        let revoked = self.revoked_credential_ids();
        self.issued_credentials()
            .iter()
            .enumerate()
            .filter(|(_, credential)| revoked.contains(&credential.credential.id))
            .map(|(index, _)| index)
            .collect()
    }

    /// Build and sign the StatusList2021 revocation list.
    pub fn build_status_list(&self) -> SignedStatusList {
        let credentials = self.issued_credentials();
        let size = credentials.len();
        let revoked_indices = self.revoked_indices();
        let status_list = StatusList2021 {
            id: format!("{ISSUER_DID}/status/revocation"),
            status_purpose: "revocation".to_string(),
            encoded_list: build_revocation_list(size, &revoked_indices),
            size,
            issuer: IdentityId::parse(ISSUER_DID).expect("static issuer DID"),
            issuance_date: Utc::now(),
        };
        SignedStatusList::issue(
            status_list,
            self.issuance_keys
                .last()
                .expect("at least one issuance key"),
        )
    }

    /// Project all administrative applications from the event log.
    pub fn applications(&self) -> Vec<Application> {
        Application::project(self.log.events())
    }

    /// Project all payments from the event log.
    pub fn payments(&self) -> Vec<Payment> {
        Payment::project(self.log.events())
    }

    /// Ledger balances (in EUR) for every party that has ledger activity.
    pub fn balances(&self) -> Vec<(IdentityId, i64)> {
        let mut parties: Vec<IdentityId> = self
            .log
            .events()
            .iter()
            .filter_map(|event| {
                event
                    .body
                    .payload
                    .get("party_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())
            })
            .collect();
        parties.sort();
        parties.dedup();
        parties
            .into_iter()
            .map(|party| {
                let amount = balance(self.log.events(), &party, "EUR");
                (party, amount)
            })
            .collect()
    }

    /// Project all consents from the event log.
    pub fn consents(&self) -> Vec<Consent> {
        Consent::project(self.log.events(), Utc::now())
    }

    /// Issue and record a credential (helper for composite life events).
    fn issue_credential(
        &mut self,
        subject: IdentityId,
        credential_type: &str,
        claims: Value,
        actor: &IdentityId,
    ) -> SignedCredential {
        let issuer = IdentityId::parse(ISSUER_DID).expect("static issuer DID");
        let credential = Credential::new(issuer, subject.clone(), credential_type, claims);
        let signed = SignedCredential::issue(
            credential,
            self.issuance_keys
                .last()
                .expect("at least one issuance key"),
        );
        self.append_event(
            "certificate.issued",
            actor.clone(),
            json!({ "credential": signed.clone(), "subject": subject }),
        );
        signed
    }

    /// Whether an active delegation lets `delegate` act for `principal` on `scope`.
    pub fn delegated(&self, principal: &IdentityId, delegate: &IdentityId, scope: &str) -> bool {
        let now = Utc::now();
        Delegation::project(self.log.events(), now).iter().any(|d| {
            d.principal == *principal
                && d.delegate == *delegate
                && d.is_active(now)
                && d.covers(scope)
        })
    }

    /// The citizen's current enrolled Ed25519 public key (latest non-revoked).
    pub fn citizen_public_key(&self, subject: &IdentityId) -> Option<VerifyingKey> {
        let revoked: Vec<String> = self
            .log
            .events()
            .iter()
            .filter(|event| event.body.kind == "key.revoked")
            .filter_map(|event| {
                let s = event
                    .body
                    .payload
                    .get("subject_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                if s != *subject {
                    return None;
                }
                event
                    .body
                    .payload
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        self.log
            .events()
            .iter()
            .filter(|event| event.body.kind == "key.enrolled")
            .filter_map(|event| {
                let s = event
                    .body
                    .payload
                    .get("subject_id")
                    .and_then(Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                if s != *subject {
                    return None;
                }
                let hex_str = event
                    .body
                    .payload
                    .get("public_key_hex")
                    .and_then(Value::as_str)?;
                if revoked.iter().any(|r| r == hex_str) {
                    return None;
                }
                let bytes: [u8; 32] = hex::decode(hex_str).ok()?.try_into().ok()?;
                VerifyingKey::from_bytes(&bytes).ok()
            })
            .next_back()
    }
}

fn is_sensitive(action: &str) -> bool {
    matches!(
        action,
        "identity.register"
            | "identity.link"
            | "certificate.issue"
            | "certificate.revoke"
            | "application.submit"
            | "application.transition"
            | "consent.grant"
            | "consent.revoke"
            | "wallet.disclose"
            | "service.register"
            | "document.sign"
            | "document.sign_self"
            | "document.rfc3161"
            | "key.enroll"
            | "key.revoke"
            | "key.rotate_citizen"
            | "delegation.grant"
            | "delegation.revoke"
            | "lifeevent.birth"
            | "lifeevent.marriage"
            | "lifeevent.relocation"
            | "lifeevent.death"
            | "lifeevent.retirement"
            | "lifeevent.tax_year"
            | "totp.enroll"
            | "notification.send"
            | "payment.initiate"
            | "payment.settle"
            | "payment.refund"
            | "payment.transfer"
            | "payment.split"
            | "payment.credit"
            | "payment.reserve"
            | "payment.commit"
            | "payment.release"
            | "key.rotate"
            | "operator.role_set"
            | "operator.list"
    )
}

impl AppState {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(App::new())))
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        Ok(Self(Arc::new(Mutex::new(App::open(path)?))))
    }

    /// Grant a session token for a username (used by tests and future admin flows).
    pub fn grant_session(&self, username: impl Into<String>) -> String {
        self.with(|app| app.grant_session(username))
    }

    /// Grant a session token for a username acting with an explicit role.
    pub fn grant_session_as(&self, username: impl Into<String>, role: Role) -> String {
        self.with(|app| app.grant_session_as(username, role))
    }

    fn with<T>(&self, f: impl FnOnce(&mut App) -> T) -> T {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }
}

impl App {
    /// Grant a session token, persisting it when running against a database.
    ///
    /// A username without a recorded role is bootstrapped as admin (used by
    /// tests and administrative flows); use `grant_session_as` to grant a
    /// session with an explicit role.
    pub fn grant_session(&mut self, username: impl Into<String>) -> String {
        let username = username.into();
        if !self.auth.has_role(&username) {
            self.set_role(&username, Role::Admin);
        }
        self.issue_session(username)
    }

    /// Grant a session token for a username acting with an explicit role.
    pub fn grant_session_as(&mut self, username: impl Into<String>, role: Role) -> String {
        let username = username.into();
        self.set_role(&username, role);
        self.issue_session(username)
    }

    /// Record a role for an operator in memory and, when persistent, in SQLite.
    pub fn set_role(&mut self, username: &str, role: Role) {
        self.auth.set_role(username, role);
        self.persist_role(username);
    }

    fn issue_session(&mut self, username: String) -> String {
        let token = self.auth.grant_session(username.clone());
        if let Some(db) = &self.events_db
            && let Err(err) = db.save_session(&token, &username)
        {
            tracing::error!(%err, "failed to persist session");
        }
        token
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Build the full application router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/identities", get(identities_page).post(create_identity))
        .route("/applications", get(applications_page))
        .route("/payments", get(payments_page))
        .route("/payments/webhook", post(webhook::webhook))
        .route("/payments/export", get(payments_export))
        .route("/wallet", get(wallet_page))
        .route("/events", get(events_page))
        .route("/events/table", get(events_table_fragment))
        .route("/certificates", get(certificates_page))
        .route("/certificates/status-list", get(status_list))
        .route("/operators", get(operators_page))
        .route("/auth", get(auth_page))
        .route("/auth/register/start", post(auth::register_start))
        .route(
            "/auth/register/finish/{username}",
            post(auth::register_finish),
        )
        .route("/auth/login/start/{username}", post(auth::login_start))
        .route("/auth/login/finish/{username}", post(auth::login_finish))
        .route("/auth/me", get(auth::me))
        .route("/healthz", get(healthz))
        .route("/ai", get(ai_page))
        .route("/api/ai/assistant", post(ai_assistant))
        .route("/api/requests", post(submit_request))
        .with_state(state)
}

#[derive(serde::Deserialize)]
struct AiMessage {
    message: String,
}

async fn ai_page() -> Html<String> {
    page(templates::ai_assistant_page())
}

async fn ai_assistant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AiMessage>,
) -> Json<serde_json::Value> {
    let token = bearer_token(&headers).map(str::to_string);
    let (role, actor) = state.with(|app| {
        let info = token.as_deref().and_then(|t| app.auth_info(t));
        let role = info.as_ref().map(|(_, _, r)| *r).unwrap_or(Role::Citizen);
        let actor = info
            .as_ref()
            .and_then(|(_, id, _)| id.clone())
            .unwrap_or_else(|| IdentityId::derive("ai-guest"));
        (role, actor)
    });

    let user = body.message.trim().to_string();
    if user.is_empty() {
        return Json(json!({ "reply": "اكتب سؤالك أولاً." }));
    }

    let client = egov_ai::SidecarClient::new(egov_ai::AiConfig::default());
    let system = egov_ai::build_system_prompt(role);
    let content = match client.chat(&system, &user) {
        Ok(content) => content,
        Err(err) => {
            tracing::warn!("AI sidecar unavailable: {err}");
            return Json(json!({
                "reply": "عذراً، خدمة المساعد المحلي غير متاحة الآن. تأكد من تشغيل خادم النموذج (llama-server / Ollama).",
                "error": err.to_string(),
            }));
        }
    };

    let intent = match egov_ai::parse_intent(&content) {
        Ok(intent) => intent,
        Err(_) => egov_ai::AssistantIntent::Reply(content),
    };

    match intent {
        egov_ai::AssistantIntent::Reply(reply) => {
            state.with(|app| {
                app.append_event(
                    "ai.assistant",
                    actor.clone(),
                    json!({ "role": role.as_str(), "message": user, "outcome": "reply" }),
                )
            });
            Json(json!({ "reply": reply }))
        }
        egov_ai::AssistantIntent::Action { action, params } => {
            if !egov_ai::is_allowed_readonly(&action) {
                state.with(|app| {
                    app.append_event(
                        "ai.assistant",
                        actor.clone(),
                        json!({ "role": role.as_str(), "message": user, "action": action, "outcome": "denied" }),
                    )
                });
                return Json(json!({
                    "reply": "أستطيع فقط القراءة والاستعلام، لا تنفيذ هذا الإجراء.",
                    "action": action,
                    "denied": true,
                }));
            }

            let request = RequestEnvelope::new(actor.clone(), action.clone(), params.clone());
            let response = state.with(|app| app.handle_with_auth(&request, token.as_deref()));
            state.with(|app| {
                app.append_event(
                    "ai.assistant",
                    actor.clone(),
                    json!({
                        "role": role.as_str(),
                        "message": user,
                        "action": action,
                        "status": response.status,
                        "outcome": "executed",
                    }),
                )
            });
            Json(json!({
                "action": action,
                "params": params,
                "status": response.status,
                "result": response.payload,
            }))
        }
    }
}

fn page(markup: Markup) -> Html<String> {
    Html(markup.into_string())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

async fn home(State(state): State<AppState>) -> Html<String> {
    let (identities, events, chain_ok) = state.with(|app| {
        (
            app.identities.list().len(),
            app.log.len(),
            app.log.verify().is_ok(),
        )
    });
    page(templates::home(identities, events, chain_ok))
}

async fn identities_page(State(state): State<AppState>) -> Html<String> {
    let identities = state.with(|app| app.identities.list());
    page(templates::identities(&identities))
}

#[derive(Debug, Deserialize)]
struct CreateIdentityForm {
    registry_key: String,
    display_name: String,
}

async fn create_identity(
    State(state): State<AppState>,
    Form(form): Form<CreateIdentityForm>,
) -> Response {
    let actor = IdentityId::derive(&form.registry_key);
    let result =
        state.with(|app| app.register_identity(&form.registry_key, &form.display_name, &actor));
    if let Err(err) = result {
        tracing::warn!(%err, "identity registration rejected");
    }
    Redirect::to("/identities").into_response()
}

async fn applications_page(State(state): State<AppState>) -> Html<String> {
    let applications = state.with(|app| app.applications());
    page(templates::applications(&applications))
}

async fn payments_page(State(state): State<AppState>) -> Html<String> {
    let (payments, balances) = state.with(|app| (app.payments(), app.balances()));
    page(templates::payments(&payments, &balances))
}

async fn payments_export(State(state): State<AppState>) -> Response {
    let payments = state.with(|app| app.payments());
    let mut csv = String::from(
        "id,payer,amount,currency,status,provider_ref,reference,idempotency_key,created_at\n",
    );
    for payment in &payments {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            payment.id,
            payment.payer,
            payment.amount,
            payment.currency,
            payment.status.as_str(),
            payment.provider_ref.as_deref().unwrap_or(""),
            payment.reference.as_deref().unwrap_or(""),
            payment.idempotency_key.as_deref().unwrap_or(""),
            payment.created_at.to_rfc3339(),
        ));
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "text/csv".parse().unwrap());
    (headers, csv).into_response()
}

#[derive(Debug, Deserialize)]
struct WalletQuery {
    subject: Option<String>,
}

async fn wallet_page(
    State(state): State<AppState>,
    Query(query): Query<WalletQuery>,
) -> Html<String> {
    let subject = query
        .subject
        .as_deref()
        .and_then(|raw| IdentityId::parse(raw).ok());
    let credentials = match &subject {
        Some(subject) => state.with(|app| app.credentials_for(subject)),
        None => Vec::new(),
    };
    page(templates::wallet(subject.as_ref(), &credentials))
}

async fn events_page(State(state): State<AppState>) -> Html<String> {
    let (events, chain_ok) =
        state.with(|app| (app.log.events().to_vec(), app.log.verify().is_ok()));
    page(templates::events_page(&events, chain_ok))
}

async fn events_table_fragment(State(state): State<AppState>) -> Html<String> {
    let (events, chain_ok) =
        state.with(|app| (app.log.events().to_vec(), app.log.verify().is_ok()));
    page(templates::events_table(&events, chain_ok))
}

async fn certificates_page(State(state): State<AppState>) -> Html<String> {
    let (credentials, revoked) =
        state.with(|app| (app.issued_credentials(), app.revoked_credential_ids()));
    page(templates::certificates(&credentials, &revoked))
}

async fn status_list(State(state): State<AppState>) -> Json<Value> {
    let status_list = state.with(|app| app.build_status_list());
    Json(json!({ "status_list": status_list }))
}

async fn operators_page() -> Html<String> {
    page(templates::operators(&Role::ALL))
}

async fn auth_page() -> Html<String> {
    page(templates::auth_page())
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    let (identities, events, chain_ok) = state.with(|app| {
        (
            app.identities.list().len(),
            app.log.len(),
            app.log.verify().is_ok(),
        )
    });
    Json(json!({
        "status": "ok",
        "identities": identities,
        "events": events,
        "event_chain_ok": chain_ok,
    }))
}

async fn submit_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RequestEnvelope>,
) -> Json<ResponseEnvelope> {
    let token = bearer_token(&headers).map(str::to_string);
    let response = state.with(|app| app.handle_with_auth(&request, token.as_deref()));
    Json(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripe_provider_requires_a_key() {
        let provider = StripeProvider {
            secret_key: String::new(),
        };
        let request = PaymentRequest {
            amount_minor: 100,
            currency: "eur".to_string(),
            reference: None,
            payer_iban: None,
        };
        assert!(provider.authorize(&request).is_err());
    }
}

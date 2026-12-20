//! FIDO2 / WebAuthn passkey authentication for operators (POC).
//!
//! Operators register one or more passkeys and authenticate with them; a
//! successful login yields a session token. Operators, passkeys, sessions, and
//! in-flight challenge state are persisted in SQLite. An authenticated operator
//! can also be linked to a civil identity (eIDAS-lite binding).

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use egov_core::identity::IdentityId;
use egov_core::rbac::Role;
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::*;

use crate::storage::Database;
use crate::{App, AppError, AppState};

pub(crate) struct Operator {
    pub user_uuid: Uuid,
    pub display_name: String,
    pub passkeys: Vec<Passkey>,
}

pub struct AuthState {
    webauthn: Webauthn,
    operators: HashMap<String, Operator>,
    pending_registrations: HashMap<String, PasskeyRegistration>,
    pending_authentications: HashMap<String, PasskeyAuthentication>,
    sessions: HashMap<String, String>,
    /// Operator username -> linked civil identity.
    links: HashMap<String, IdentityId>,
    /// Operator username -> role; operators without an entry are citizens.
    roles: HashMap<String, Role>,
}

impl AuthState {
    pub fn new() -> Self {
        let rp_id = std::env::var("WEBAUTHN_RP_ID").unwrap_or_else(|_| "localhost".to_string());
        let rp_origin = std::env::var("WEBAUTHN_ORIGIN")
            .unwrap_or_else(|_| "http://localhost:3000".to_string());
        let webauthn = build_webauthn(&rp_id, &rp_origin)
            .expect("default WebAuthn configuration must be valid");
        Self {
            webauthn,
            operators: HashMap::new(),
            pending_registrations: HashMap::new(),
            pending_authentications: HashMap::new(),
            sessions: HashMap::new(),
            links: HashMap::new(),
            roles: HashMap::new(),
        }
    }

    pub fn load(&mut self, db: &Database) -> Result<(), AppError> {
        for row in db.load_operators()? {
            let Ok(user_uuid) = Uuid::parse_str(&row.user_uuid) else {
                continue;
            };
            let passkeys: Vec<Passkey> = serde_json::from_str(&row.passkeys).unwrap_or_default();
            self.operators.insert(
                row.username,
                Operator {
                    user_uuid,
                    display_name: row.display_name,
                    passkeys,
                },
            );
        }
        for (token, username) in db.load_sessions()? {
            self.sessions.insert(token, username);
        }
        for (operator, identity) in db.load_links()? {
            if let Ok(id) = IdentityId::parse(identity) {
                self.links.insert(operator, id);
            }
        }
        for (username, raw_role) in db.load_roles()? {
            if let Some(role) = Role::parse(&raw_role) {
                self.roles.insert(username, role);
            }
        }
        for (key, kind, state_json) in db.load_webauthn_states()? {
            let username = key
                .strip_prefix("reg:")
                .or_else(|| key.strip_prefix("auth:"))
                .unwrap_or(&key)
                .to_string();
            if kind == "registration"
                && let Ok(state) = serde_json::from_str(&state_json)
            {
                self.pending_registrations.insert(username, state);
            } else if kind == "authentication"
                && let Ok(state) = serde_json::from_str(&state_json)
            {
                self.pending_authentications.insert(username, state);
            }
        }
        Ok(())
    }

    pub(crate) fn operator(&self, username: &str) -> Option<&Operator> {
        self.operators.get(username)
    }

    /// The role of an operator; operators without an explicit role are citizens.
    pub(crate) fn role(&self, username: &str) -> Role {
        self.roles.get(username).copied().unwrap_or(Role::Citizen)
    }

    /// Whether an operator has an explicitly recorded role.
    pub(crate) fn has_role(&self, username: &str) -> bool {
        self.roles.contains_key(username)
    }

    pub(crate) fn set_role(&mut self, username: &str, role: Role) {
        self.roles.insert(username.to_string(), role);
    }

    /// All known operators (registered passkeys or assigned roles) with their
    /// role and whether a passkey has been registered, sorted by username.
    pub(crate) fn operator_directory(&self) -> Vec<(String, Role, bool)> {
        let mut names: Vec<String> = self
            .operators
            .keys()
            .chain(self.roles.keys())
            .cloned()
            .collect();
        names.sort();
        names.dedup();
        names
            .into_iter()
            .map(|name| {
                let role = self.role(&name);
                let registered = self
                    .operators
                    .get(&name)
                    .is_some_and(|operator| !operator.passkeys.is_empty());
                (name, role, registered)
            })
            .collect()
    }

    pub(crate) fn link_identity(&mut self, username: &str, identity: IdentityId) {
        self.operators
            .entry(username.to_string())
            .or_insert_with(|| Operator {
                user_uuid: Uuid::new_v4(),
                display_name: username.to_string(),
                passkeys: Vec::new(),
            });
        self.links.insert(username.to_string(), identity);
    }

    pub(crate) fn linked_identity(&self, username: &str) -> Option<IdentityId> {
        self.links.get(username).cloned()
    }

    fn register_start(
        &mut self,
        username: &str,
        display_name: &str,
    ) -> Result<(CreationChallengeResponse, String), String> {
        let operator = self
            .operators
            .entry(username.to_string())
            .or_insert_with(|| Operator {
                user_uuid: Uuid::new_v4(),
                display_name: display_name.to_string(),
                passkeys: Vec::new(),
            });
        let exclude = if operator.passkeys.is_empty() {
            None
        } else {
            Some(
                operator
                    .passkeys
                    .iter()
                    .map(|passkey| passkey.cred_id().clone())
                    .collect(),
            )
        };
        let user_uuid = operator.user_uuid;
        let (ccr, state) = self
            .webauthn
            .start_passkey_registration(user_uuid, username, display_name, exclude)
            .map_err(|err| err.to_string())?;
        let state_json = serde_json::to_string(&state).map_err(|err| err.to_string())?;
        self.pending_registrations
            .insert(username.to_string(), state);
        Ok((ccr, state_json))
    }

    fn register_finish(
        &mut self,
        username: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> Result<(), String> {
        let state = self
            .pending_registrations
            .remove(username)
            .ok_or_else(|| "no pending registration for this username".to_string())?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|err| err.to_string())?;
        let operator = self
            .operators
            .get_mut(username)
            .ok_or_else(|| "unknown operator".to_string())?;
        operator.passkeys.push(passkey);
        // Bootstrap: the very first operator registered on a fresh platform is
        // its administrator; everyone else starts as a citizen.
        if self.roles.is_empty() && self.operators.len() == 1 {
            self.roles.insert(username.to_string(), Role::Admin);
        }
        Ok(())
    }

    fn login_start(
        &mut self,
        username: &str,
    ) -> Result<(RequestChallengeResponse, String), String> {
        let operator = self
            .operators
            .get(username)
            .ok_or_else(|| "unknown operator".to_string())?;
        if operator.passkeys.is_empty() {
            return Err("operator has no registered passkeys".to_string());
        }
        let (rcr, state) = self
            .webauthn
            .start_passkey_authentication(&operator.passkeys)
            .map_err(|err| err.to_string())?;
        let state_json = serde_json::to_string(&state).map_err(|err| err.to_string())?;
        self.pending_authentications
            .insert(username.to_string(), state);
        Ok((rcr, state_json))
    }

    fn login_finish(
        &mut self,
        username: &str,
        credential: &PublicKeyCredential,
    ) -> Result<String, String> {
        let state = self
            .pending_authentications
            .remove(username)
            .ok_or_else(|| "no pending authentication for this username".to_string())?;
        let auth_result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)
            .map_err(|err| err.to_string())?;
        let operator = self
            .operators
            .get_mut(username)
            .ok_or_else(|| "unknown operator".to_string())?;
        for passkey in &mut operator.passkeys {
            let _ = passkey.update_credential(&auth_result);
        }
        let token = Uuid::new_v4().to_string();
        self.sessions.insert(token.clone(), username.to_string());
        Ok(token)
    }

    pub fn session(&self, token: &str) -> Option<&str> {
        self.sessions.get(token).map(String::as_str)
    }

    /// Grant a session token for a username (used by tests and future admin flows).
    pub(crate) fn grant_session(&mut self, username: impl Into<String>) -> String {
        let token = Uuid::new_v4().to_string();
        self.sessions.insert(token.clone(), username.into());
        token
    }
}

impl Default for AuthState {
    fn default() -> Self {
        Self::new()
    }
}

fn build_webauthn(rp_id: &str, rp_origin: &str) -> Result<Webauthn, String> {
    let origin = Url::parse(rp_origin).map_err(|err| err.to_string())?;
    let builder = WebauthnBuilder::new(rp_id, &origin).map_err(|err| err.to_string())?;
    builder.build().map_err(|err| err.to_string())
}

impl App {
    pub fn auth_register_start(
        &mut self,
        username: &str,
        display_name: &str,
    ) -> Result<CreationChallengeResponse, String> {
        let (ccr, state_json) = self.auth.register_start(username, display_name)?;
        if let Some(db) = &self.events_db {
            let _ = db.save_webauthn_state(&format!("reg:{username}"), "registration", &state_json);
        }
        Ok(ccr)
    }

    pub fn auth_register_finish(
        &mut self,
        username: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> Result<(), String> {
        self.auth.register_finish(username, credential)?;
        self.persist_operator(username);
        if self.auth.has_role(username) {
            self.persist_role(username);
        }
        if let Some(db) = &self.events_db {
            let _ = db.delete_webauthn_state(&format!("reg:{username}"));
        }
        Ok(())
    }

    pub fn auth_login_start(&mut self, username: &str) -> Result<RequestChallengeResponse, String> {
        let (rcr, state_json) = self.auth.login_start(username)?;
        if let Some(db) = &self.events_db {
            let _ =
                db.save_webauthn_state(&format!("auth:{username}"), "authentication", &state_json);
        }
        Ok(rcr)
    }

    pub fn auth_login_finish(
        &mut self,
        username: &str,
        credential: &PublicKeyCredential,
    ) -> Result<String, String> {
        let token = self.auth.login_finish(username, credential)?;
        self.persist_operator(username);
        if let Some(db) = &self.events_db {
            let _ = db.delete_webauthn_state(&format!("auth:{username}"));
            if let Err(err) = db.save_session(&token, username) {
                tracing::error!(%err, "failed to persist session");
            }
        }
        Ok(token)
    }

    pub fn auth_session(&self, token: &str) -> Option<String> {
        self.auth.session(token).map(str::to_string)
    }

    pub fn auth_info(&self, token: &str) -> Option<(String, Option<IdentityId>, Role)> {
        let username = self.auth.session(token)?.to_string();
        let linked = self.auth.linked_identity(&username);
        let role = self.auth.role(&username);
        Some((username, linked, role))
    }

    pub(crate) fn persist_operator(&self, username: &str) {
        let Some(db) = &self.events_db else {
            return;
        };
        let Some(operator) = self.auth.operator(username) else {
            return;
        };
        let passkeys = serde_json::to_string(&operator.passkeys).unwrap_or_default();
        if let Err(err) = db.save_operator(
            username,
            &operator.user_uuid.to_string(),
            &operator.display_name,
            &passkeys,
        ) {
            tracing::error!(%err, "failed to persist operator");
        }
    }

    /// Persist the operator's current role when running against a database.
    pub(crate) fn persist_role(&self, username: &str) {
        let Some(db) = &self.events_db else {
            return;
        };
        if let Err(err) = db.save_role(username, self.auth.role(username).as_str()) {
            tracing::error!(%err, "failed to persist operator role");
        }
    }
}

type ApiError = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": message.into() })))
}

#[derive(Debug, Deserialize)]
pub struct RegisterStartBody {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
}

pub async fn register_start(
    State(state): State<AppState>,
    Json(body): Json<RegisterStartBody>,
) -> Result<Json<CreationChallengeResponse>, ApiError> {
    let username = body.username.trim().to_string();
    if username.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "username is required"));
    }
    let display_name = if body.display_name.trim().is_empty() {
        username.clone()
    } else {
        body.display_name.trim().to_string()
    };
    let ccr = state
        .with(|app| app.auth_register_start(&username, &display_name))
        .map_err(|msg| error(StatusCode::BAD_REQUEST, msg))?;
    Ok(Json(ccr))
}

pub async fn register_finish(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(credential): Json<RegisterPublicKeyCredential>,
) -> Result<Json<Value>, ApiError> {
    state
        .with(|app| app.auth_register_finish(&username, &credential))
        .map_err(|msg| error(StatusCode::BAD_REQUEST, msg))?;
    Ok(Json(json!({ "registered": true, "username": username })))
}

pub async fn login_start(
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> Result<Json<RequestChallengeResponse>, ApiError> {
    let rcr = state
        .with(|app| app.auth_login_start(&username))
        .map_err(|msg| error(StatusCode::NOT_FOUND, msg))?;
    Ok(Json(rcr))
}

pub async fn login_finish(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(credential): Json<PublicKeyCredential>,
) -> Result<Json<Value>, ApiError> {
    let token = state
        .with(|app| app.auth_login_finish(&username, &credential))
        .map_err(|msg| error(StatusCode::UNAUTHORIZED, msg))?;
    Ok(Json(json!({
        "authenticated": true,
        "username": username,
        "session_token": token,
    })))
}

pub async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let (username, linked, role) = state
        .with(|app| app.auth_info(token))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid session token"))?;
    Ok(Json(json!({
        "username": username,
        "role": role.as_str(),
        "linked_identity": linked,
    })))
}

//! HTTP layer: axum + Maud server-side rendering + HTMX fragments,
//! on top of the core primitives in `egov-core`.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use egov_core::envelope::{RequestEnvelope, ResponseEnvelope};
use egov_core::event_log::EventLog;
use egov_core::identity::{
    Identity, IdentityError, IdentityId, IdentityStore, InMemoryIdentityStore,
};
use maud::Markup;
use serde::Deserialize;
use serde_json::{Value, json};

pub mod templates;

/// Shared, thread-safe application state.
#[derive(Clone)]
pub struct AppState(Arc<Mutex<App>>);

/// The application: civil registry plus signed event log.
pub struct App {
    pub identities: InMemoryIdentityStore,
    pub log: EventLog,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            identities: InMemoryIdentityStore::new(),
            log: EventLog::new(EventLog::generate_key()),
        }
    }

    /// Register an identity and record the event in the audit log.
    pub fn register_identity(
        &mut self,
        registry_key: &str,
        display_name: &str,
        actor: &IdentityId,
    ) -> Result<Identity, IdentityError> {
        let identity = self.identities.register(registry_key, display_name)?;
        if let Err(err) = self.log.append(
            "identity.registered",
            actor.clone(),
            json!({ "identity_id": identity.id, "display_name": identity.display_name }),
        ) {
            tracing::error!(%err, "failed to append identity.registered event");
        }
        Ok(identity)
    }

    /// Handle a request envelope and produce its correlated response.
    pub fn handle(&mut self, request: &RequestEnvelope) -> ResponseEnvelope {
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
            "event.list" => {
                let events = self.log.events();
                ResponseEnvelope::ok(request, json!({ "events": events }))
            }
            other => ResponseEnvelope::rejected(request, format!("unknown action: {other}")),
        }
    }
}

impl AppState {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(App::new())))
    }

    fn with<T>(&self, f: impl FnOnce(&mut App) -> T) -> T {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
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
        .route("/events", get(events_page))
        .route("/events/table", get(events_table_fragment))
        .route("/healthz", get(healthz))
        .route("/api/requests", post(submit_request))
        .with_state(state)
}

fn page(markup: Markup) -> Html<String> {
    Html(markup.into_string())
}

async fn home(State(state): State<AppState>) -> Html<String> {
    let (identities, events, chain_ok) = state.with(|app| {
        (
            app.identities.len(),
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

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    let (identities, events, chain_ok) = state.with(|app| {
        (
            app.identities.len(),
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
    Json(request): Json<RequestEnvelope>,
) -> Json<ResponseEnvelope> {
    let response = state.with(|app| app.handle(&request));
    Json(response)
}

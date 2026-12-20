use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use egov_core::envelope::{RequestEnvelope, ResponseEnvelope, Status};
use egov_core::identity::IdentityId;
use egov_core::rbac::Role;
use egov_server::{AppState, router};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn body_string(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn post_json(uri: &str, body: &impl serde::Serialize) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn post_json_auth(uri: &str, body: &impl serde::Serialize, token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn actor() -> IdentityId {
    IdentityId::derive("LU-operator-1")
}

fn session(state: &AppState) -> String {
    state.grant_session("operator1")
}

#[tokio::test]
async fn healthz_reports_empty_platform() {
    let app = router(AppState::new());
    let response = app
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["identities"], 0);
    assert_eq!(json["events"], 0);
    assert_eq!(json["event_chain_ok"], true);
}

#[tokio::test]
async fn api_sensitive_action_requires_auth() {
    let app = router(AppState::new());
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let response = app
        .oneshot(post_json("/api/requests", &register))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Unauthorized);
}

#[tokio::test]
async fn api_register_then_get_identity() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);

    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada Lovelace" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.request_id, register.id);
    let id = envelope.payload["identity"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let get = RequestEnvelope::new(actor(), "identity.get", serde_json::json!({ "id": id }));
    let response = app.oneshot(post_json("/api/requests", &get)).await.unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["identity"]["display_name"], "Ada Lovelace");
}

#[tokio::test]
async fn api_rejects_duplicate_and_unknown() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let duplicate = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Dup" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &duplicate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    let unknown = RequestEnvelope::new(actor(), "does.not.exist", serde_json::json!({}));
    let response = app
        .oneshot(post_json("/api/requests", &unknown))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn api_get_unknown_identity_is_not_found() {
    let app = router(AppState::new());
    let id = IdentityId::derive("missing");
    let get = RequestEnvelope::new(actor(), "identity.get", serde_json::json!({ "id": id }));
    let response = app.oneshot(post_json("/api/requests", &get)).await.unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::NotFound);
}

#[tokio::test]
async fn form_registration_redirects_and_appears_in_html() {
    let app = router(AppState::new());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/identities")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "registry_key=LU-1990-0001&display_name=Ada+Lovelace",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/identities");

    let page = app
        .clone()
        .oneshot(Request::get("/identities").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(page).await;
    assert!(html.contains("Ada Lovelace"));
    assert!(html.contains("did:egov:"));

    let events = app
        .oneshot(Request::get("/events").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(events).await;
    assert!(html.contains("identity.registered"));
    assert!(html.contains("verified"));
}

#[tokio::test]
async fn event_verify_reports_chain_ok() {
    let app = router(AppState::new());
    let verify = RequestEnvelope::new(actor(), "event.verify", serde_json::json!({}));
    let response = app
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["chain_ok"], true);
}

#[tokio::test]
async fn certificate_issue_list_and_verify() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let subject = IdentityId::derive("LU-1990-0001");

    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": subject,
            "type": "EducationalCertificate",
            "claims": { "degree": "BSc Computer Science", "year": 2026 }
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let credential = envelope.payload["credential"].clone();
    assert_eq!(credential["type"][1], "EducationalCertificate");

    let list = RequestEnvelope::new(actor(), "certificate.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["credentials"].as_array().unwrap().len(), 1);

    let verify = RequestEnvelope::new(
        actor(),
        "certificate.verify",
        serde_json::json!({ "credential": credential }),
    );
    let response = app
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
}

#[tokio::test]
async fn certificates_page_renders_issued_credential() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": IdentityId::derive("LU-1990-0001"),
            "type": "EducationalCertificate",
            "claims": { "degree": "BSc" }
        }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();

    let response = app
        .oneshot(Request::get("/certificates").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("EducationalCertificate"));
    assert!(html.contains("did:egov:"));
    assert!(html.contains("Ed25519Signature2020"));
}

#[tokio::test]
async fn persistence_survives_restart() {
    let db = std::env::temp_dir().join(format!("egov-persist-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }

    let state = AppState::open(&db).unwrap();
    let token = state.grant_session("operator1");
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    drop(app);

    // Reopen the same database: identity and signed chain must survive.
    let app = router(AppState::open(&db).unwrap());
    let list = RequestEnvelope::new(actor(), "identity.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["identities"].as_array().unwrap().len(), 1);

    let verify = RequestEnvelope::new(actor(), "event.verify", serde_json::json!({}));
    let response = app
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["chain_ok"], true);
    assert!(envelope.payload["events"].as_u64().unwrap() >= 2);

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
}

#[tokio::test]
async fn auth_register_start_returns_public_key_options() {
    let app = router(AppState::new());
    let response = app
        .oneshot(post_json(
            "/auth/register/start",
            &serde_json::json!({ "username": "operator1", "display_name": "Operator One" }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert!(json["publicKey"]["challenge"].is_string());
    assert!(json["publicKey"]["user"]["id"].is_string());
    assert_eq!(json["publicKey"]["rp"]["id"], "localhost");
}

#[tokio::test]
async fn auth_login_start_unknown_operator_is_not_found() {
    let app = router(AppState::new());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login/start/nobody")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_me_requires_valid_token() {
    let app = router(AppState::new());
    let response = app
        .clone()
        .oneshot(Request::get("/auth/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header("Authorization", "Bearer bogus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn auth_page_renders() {
    let app = router(AppState::new());
    let response = app
        .oneshot(Request::get("/auth").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("Passkey authentication"));
    assert!(html.contains("navigator.credentials.create"));
}

#[tokio::test]
async fn key_rotation_keeps_old_credentials_valid() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let subject = IdentityId::derive("LU-1990-0001");

    let issue1 = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": subject.clone(), "type": "EducationalCertificate", "claims": { "n": 1 } }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue1, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let credential_old = envelope.payload["credential"].clone();

    let rotate = RequestEnvelope::new(actor(), "key.rotate", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &rotate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["issuance_keys"], 2);

    let issue2 = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": subject, "type": "EducationalCertificate", "claims": { "n": 2 } }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue2, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let credential_new = envelope.payload["credential"].clone();

    // Both old and new credentials verify against the current + historical keys.
    for credential in [credential_old, credential_new] {
        let verify = RequestEnvelope::new(
            actor(),
            "certificate.verify",
            serde_json::json!({ "credential": credential }),
        );
        let response = app
            .clone()
            .oneshot(post_json("/api/requests", &verify))
            .await
            .unwrap();
        let envelope: ResponseEnvelope =
            serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(envelope.payload["verified"], true);
    }
}

#[tokio::test]
async fn session_survives_restart() {
    let db = std::env::temp_dir().join(format!("egov-session-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }

    let token = {
        let state = AppState::open(&db).unwrap();
        let token = state.grant_session("operator1");
        let app = router(state);
        drop(app);
        token
    };

    let app = router(AppState::open(&db).unwrap());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(json["username"], "operator1");

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
}

#[tokio::test]
async fn identity_link_binds_operator_to_civil_identity() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let link = RequestEnvelope::new(
        actor(),
        "identity.link",
        serde_json::json!({ "registry_key": "LU-1990-0001" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &link, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["linked"], true);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(json["username"], "operator1");
    assert_eq!(
        json["linked_identity"],
        IdentityId::derive("LU-1990-0001").to_string()
    );
}

#[tokio::test]
async fn application_workflow_issues_certificate_on_approval() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let subject = IdentityId::derive("LU-1990-0001");

    let submit = RequestEnvelope::new(
        actor(),
        "application.submit",
        serde_json::json!({ "subject_id": subject, "service": "residence", "data": { "reason": "study" } }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &submit, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let application_id = envelope.payload["application_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Illegal transition submitted -> approved is rejected.
    let bad = RequestEnvelope::new(
        actor(),
        "application.transition",
        serde_json::json!({ "application_id": application_id, "to": "approved" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &bad, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    let review = RequestEnvelope::new(
        actor(),
        "application.transition",
        serde_json::json!({ "application_id": application_id, "to": "in_review" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &review, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let approve = RequestEnvelope::new(
        actor(),
        "application.transition",
        serde_json::json!({ "application_id": application_id, "to": "approved", "note": "ok" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &approve, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let credential = envelope.payload["credential"].clone();
    assert_eq!(credential["type"][1], "ServiceCertificate");

    let verify = RequestEnvelope::new(
        actor(),
        "certificate.verify",
        serde_json::json!({ "credential": credential }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);

    let get = RequestEnvelope::new(
        actor(),
        "application.get",
        serde_json::json!({ "application_id": application_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &get))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["application"]["status"], "approved");

    let response = app
        .oneshot(Request::get("/applications").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("residence"));
    assert!(html.contains("approved"));
}

#[tokio::test]
async fn certificate_revoke_invalidates_verification() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": IdentityId::derive("LU-1990-0001"),
            "type": "EducationalCertificate",
            "claims": { "degree": "BSc" }
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let credential = envelope.payload["credential"].clone();
    let credential_id = credential["id"].as_str().unwrap().to_string();

    let verify = RequestEnvelope::new(
        actor(),
        "certificate.verify",
        serde_json::json!({ "credential": credential }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
    assert_eq!(envelope.payload["revoked"], false);

    let revoke = RequestEnvelope::new(
        actor(),
        "certificate.revoke",
        serde_json::json!({ "credential_id": credential_id, "reason": "issued in error" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &revoke, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["revoked"], true);

    let verify = RequestEnvelope::new(
        actor(),
        "certificate.verify",
        serde_json::json!({ "credential": credential }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], false);
    assert_eq!(envelope.payload["revoked"], true);

    let response = app
        .oneshot(Request::get("/certificates").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(html.contains("revoked"));
}

#[tokio::test]
async fn status_list_marks_revoked_credential() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let subject = IdentityId::derive("LU-1990-0001");

    let issue1 = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": subject, "type": "EducationalCertificate", "claims": { "n": 1 } }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue1, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let id1 = envelope.payload["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let issue2 = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "type": "EducationalCertificate", "claims": { "n": 2 } }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue2, &token))
        .await
        .unwrap();

    let revoke = RequestEnvelope::new(
        actor(),
        "certificate.revoke",
        serde_json::json!({ "credential_id": id1 }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &revoke, &token))
        .await
        .unwrap();

    let response = app
        .oneshot(
            Request::get("/certificates/status-list")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    let status_list = &json["status_list"];
    assert_eq!(status_list["size"], 2);
    assert_eq!(status_list["statusPurpose"], "revocation");
    assert_eq!(status_list["proof"]["type"], "Ed25519Signature2020");
    // index 0 revoked (bit 0 set), index 1 active (bit 1 clear) -> 0b1000_0000 -> "gA"
    assert_eq!(status_list["encodedList"], "gA");
}

#[tokio::test]
async fn totp_enroll_and_verify() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let subject = IdentityId::derive("LU-1990-0001");

    let enroll = RequestEnvelope::new(
        actor(),
        "totp.enroll",
        serde_json::json!({ "subject_id": subject }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &enroll, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let secret_b32 = envelope.payload["secret"].as_str().unwrap().to_string();
    assert!(
        envelope.payload["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );

    let secret = egov_core::otp::base32_decode(&secret_b32).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = egov_core::otp::totp(
        &secret,
        now / egov_core::otp::STEP_SECS,
        egov_core::otp::DIGITS,
    );

    let verify = RequestEnvelope::new(
        actor(),
        "totp.verify",
        serde_json::json!({ "subject_id": subject, "code": code }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["valid"], true);

    let bad = RequestEnvelope::new(
        actor(),
        "totp.verify",
        serde_json::json!({ "subject_id": subject, "code": 999999 }),
    );
    let response = app.oneshot(post_json("/api/requests", &bad)).await.unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["valid"], false);
}

#[tokio::test]
async fn notification_send_records_event() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let send = RequestEnvelope::new(
        actor(),
        "notification.send",
        serde_json::json!({ "channel": "sms", "to": "+352600000000", "message": "Your code is 123456" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &send, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["sent"], true);

    let response = app
        .oneshot(Request::get("/events").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(html.contains("notification.sent"));
}

#[tokio::test]
async fn payment_lifecycle_initiate_settle_refund() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let payer = IdentityId::derive("LU-1990-0001");

    let initiate = RequestEnvelope::new(
        actor(),
        "payment.initiate",
        serde_json::json!({ "payer_id": payer, "amount": 2500, "currency": "EUR", "reference": "app-1" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["status"], "authorized");
    let payment_id = envelope.payload["payment_id"].as_str().unwrap().to_string();

    let settle = RequestEnvelope::new(
        actor(),
        "payment.settle",
        serde_json::json!({ "payment_id": payment_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &settle, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let refund = RequestEnvelope::new(
        actor(),
        "payment.refund",
        serde_json::json!({ "payment_id": payment_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &refund, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let get = RequestEnvelope::new(
        actor(),
        "payment.get",
        serde_json::json!({ "payment_id": payment_id }),
    );
    let response = app.oneshot(post_json("/api/requests", &get)).await.unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["payment"]["status"], "refunded");
    assert_eq!(envelope.payload["payment"]["amount"], 2500);
}

#[tokio::test]
async fn payments_page_renders() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let initiate = RequestEnvelope::new(
        actor(),
        "payment.initiate",
        serde_json::json!({ "payer_id": IdentityId::derive("LU-1990-0001"), "amount": 5000, "currency": "EUR", "reference": "app-1" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();

    let response = app
        .oneshot(Request::get("/payments").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("authorized"));
    assert!(html.contains("EUR"));
    assert!(html.contains("app-1"));
}

#[tokio::test]
async fn payment_webhook_settles_with_valid_signature() {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let initiate = RequestEnvelope::new(
        actor(),
        "payment.initiate",
        serde_json::json!({ "payer_id": IdentityId::derive("LU-1990-0001"), "amount": 1000, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let payment_id = envelope.payload["payment_id"].as_str().unwrap().to_string();

    let secret = "egov-dev-webhook-secret-change-me";
    let body = serde_json::json!({ "payment_id": payment_id, "status": "settled", "provider_ref": "psp-1" })
        .to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/payments/webhook")
                .header("content-type", "application/json")
                .header("x-signature", signature)
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let get = RequestEnvelope::new(
        actor(),
        "payment.get",
        serde_json::json!({ "payment_id": payment_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &get))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["payment"]["status"], "settled");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/payments/webhook")
                .header("content-type", "application/json")
                .header("x-signature", "deadbeef")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pages_include_accessibility_attributes() {
    let app = router(AppState::new());
    let response = app
        .clone()
        .oneshot(Request::get("/auth").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(html.contains("aria-live=\"polite\""));
    assert!(html.contains(":focus-visible"));
    assert!(html.contains("noscript"));

    let response = app
        .oneshot(Request::get("/applications").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(html.contains("aria-live=\"polite\""));
    assert!(html.contains("noscript"));
}

#[tokio::test]
async fn consent_grant_revoke_and_check() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Ada"), ("LU-agency-1", "Agency")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");

    let grant = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({
            "subject_id": subject,
            "grantee_id": grantee,
            "scope": ["name"],
            "purpose": "tax filing"
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let consent_id = envelope.payload["consent_id"].as_str().unwrap().to_string();

    let check = RequestEnvelope::new(
        actor(),
        "consent.check",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": "name" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &check))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["allowed"], true);

    let revoke = RequestEnvelope::new(
        actor(),
        "consent.revoke",
        serde_json::json!({ "consent_id": consent_id }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &revoke, &token))
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &check))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["allowed"], false);
}

#[tokio::test]
async fn wallet_disclose_and_verify() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let subject = IdentityId::derive("LU-1990-0001");

    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": subject,
            "type": "IdentityCard",
            "claims": { "name": "Ada Lovelace", "age": 36 }
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let credential_id = envelope.payload["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let list = RequestEnvelope::new(
        actor(),
        "wallet.list",
        serde_json::json!({ "subject_id": subject }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["credentials"].as_array().unwrap().len(), 1);

    let disclose = RequestEnvelope::new(
        actor(),
        "wallet.disclose",
        serde_json::json!({ "subject_id": subject, "credential_id": credential_id, "fields": ["name"] }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &disclose, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let disclosure = envelope.payload["disclosure"].clone();
    assert_eq!(
        disclosure["claims"]["name"].as_str().unwrap(),
        "Ada Lovelace"
    );
    assert!(disclosure["claims"].get("age").is_none());

    let verify = RequestEnvelope::new(
        actor(),
        "wallet.verify",
        serde_json::json!({ "disclosure": disclosure }),
    );
    let response = app
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
}

#[tokio::test]
async fn service_catalogue_register_and_discover() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-agency-1", "display_name": "Agency" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let register_service = RequestEnvelope::new(
        actor(),
        "service.register",
        serde_json::json!({
            "owner_id": IdentityId::derive("LU-agency-1"),
            "name": "tax lookup",
            "description": "Get tax status",
            "endpoint": "https://api.gov/tax",
            "version": "1.0"
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register_service, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert!(envelope.payload["service_id"].is_string());

    let discover = RequestEnvelope::new(
        actor(),
        "service.discover",
        serde_json::json!({ "query": "tax" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &discover))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["services"].as_array().unwrap().len(), 1);
    assert_eq!(envelope.payload["services"][0]["name"], "tax lookup");
}

#[tokio::test]
async fn document_sign_and_verify() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let sign = RequestEnvelope::new(
        actor(),
        "document.sign",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "contract v1" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let document_id = envelope.payload["document_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(envelope.payload["hash"].as_str().unwrap().len(), 64);

    let verify = RequestEnvelope::new(
        actor(),
        "document.verify",
        serde_json::json!({ "document_id": document_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["chain_ok"], true);
    assert_eq!(envelope.payload["document"]["document_id"], document_id);
}

#[tokio::test]
async fn payment_idempotency_returns_existing() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let initiate = RequestEnvelope::new(
        actor(),
        "payment.initiate",
        serde_json::json!({ "payer_id": IdentityId::derive("LU-1990-0001"), "amount": 1000, "currency": "EUR", "idempotency_key": "key-1" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let first_id = envelope.payload["payment_id"].as_str().unwrap().to_string();

    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["idempotent"], true);
    assert_eq!(envelope.payload["payment_id"].as_str().unwrap(), first_id);

    let list = RequestEnvelope::new(actor(), "payment.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["payments"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn payment_reconcile_summary() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    for amount in [1000_i64, 2500] {
        let initiate = RequestEnvelope::new(
            actor(),
            "payment.initiate",
            serde_json::json!({ "payer_id": IdentityId::derive("LU-1990-0001"), "amount": amount, "currency": "EUR" }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &initiate, &token))
            .await
            .unwrap();
    }
    let reconcile = RequestEnvelope::new(actor(), "payment.reconcile", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &reconcile))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["summary"]["total"], 2);
    assert_eq!(envelope.payload["summary"]["authorized"], 2);
    assert_eq!(envelope.payload["summary"]["open"], 2);
}

#[tokio::test]
async fn data_exchange_requires_consent() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Ada"), ("LU-agency-1", "Agency")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");

    let grant = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": ["name"], "purpose": "verification" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();

    let exchange = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": "name" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["granted"], true);
    assert_eq!(envelope.payload["response"]["value"], "Ada");

    let exchange = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": "address" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn document_timestamp_and_verify() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let sign = RequestEnvelope::new(
        actor(),
        "document.sign",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "contract v1" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let document_id = envelope.payload["document_id"]
        .as_str()
        .unwrap()
        .to_string();

    let timestamp = RequestEnvelope::new(
        actor(),
        "document.timestamp",
        serde_json::json!({ "document_id": document_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &timestamp))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let timestamp = envelope.payload["timestamp"].clone();

    let verify = RequestEnvelope::new(
        actor(),
        "document.verify_timestamp",
        serde_json::json!({ "timestamp": timestamp }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
}

#[tokio::test]
async fn payment_export_csv() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let initiate = RequestEnvelope::new(
        actor(),
        "payment.initiate",
        serde_json::json!({ "payer_id": IdentityId::derive("LU-1990-0001"), "amount": 1000, "currency": "EUR" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &initiate, &token))
        .await
        .unwrap();

    let export = RequestEnvelope::new(actor(), "payment.export", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &export))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let csv = envelope.payload["csv"].as_str().unwrap();
    assert!(csv.starts_with("id,payer,amount,currency,status"));
    assert!(csv.contains("authorized"));
}

#[tokio::test]
async fn delegation_grant_check_revoke() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Principal"), ("LU-1990-0002", "Delegate")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let principal = IdentityId::derive("LU-1990-0001");
    let delegate = IdentityId::derive("LU-1990-0002");

    let grant = RequestEnvelope::new(
        actor(),
        "delegation.grant",
        serde_json::json!({ "principal_id": principal, "delegate_id": delegate, "scope": ["application"] }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let delegation_id = envelope.payload["delegation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let check = RequestEnvelope::new(
        actor(),
        "delegation.check",
        serde_json::json!({ "principal_id": principal, "delegate_id": delegate, "scope": "application" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &check))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["allowed"], true);

    let revoke = RequestEnvelope::new(
        actor(),
        "delegation.revoke",
        serde_json::json!({ "delegation_id": delegation_id }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &revoke, &token))
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &check))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["allowed"], false);
}

#[tokio::test]
async fn lifeevent_birth_composite() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let birth = RequestEnvelope::new(
        actor(),
        "lifeevent.birth",
        serde_json::json!({ "registry_key": "LU-2026-0001", "display_name": "Newborn", "parent_registry_key": "LU-1990-0001" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &birth, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["credential"]["claims"]["name"], "Newborn");

    let get = RequestEnvelope::new(
        actor(),
        "identity.get",
        serde_json::json!({ "id": IdentityId::derive("LU-2026-0001") }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &get))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["identity"]["display_name"], "Newborn");
}

#[tokio::test]
async fn payments_export_route_returns_csv() {
    let app = router(AppState::new());
    let response = app
        .oneshot(
            Request::get("/payments/export")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(content_type.contains("text/csv"));
    let body = body_string(response).await;
    assert!(body.starts_with("id,payer,amount,currency,status"));
}

#[tokio::test]
async fn document_rfc3161_requires_tsa_url() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let sign = RequestEnvelope::new(
        actor(),
        "document.sign",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "x" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let document_id = envelope.payload["document_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rfc = RequestEnvelope::new(
        actor(),
        "document.rfc3161",
        serde_json::json!({ "document_id": document_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &rfc, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn lifeevent_marriage_composite() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let marriage = RequestEnvelope::new(
        actor(),
        "lifeevent.marriage",
        serde_json::json!({ "spouse_a": "LU-1990-0001", "spouse_b": "LU-1990-0002" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &marriage, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(
        envelope.payload["credential"]["claims"]["spouse"]
            .as_str()
            .unwrap(),
        IdentityId::derive("LU-1990-0002").as_str()
    );
}

#[tokio::test]
async fn lifeevent_death_revokes_credentials() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "type": "IdentityCard", "claims": { "name": "Ada" } }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let credential = envelope.payload["credential"].clone();

    let death = RequestEnvelope::new(
        actor(),
        "lifeevent.death",
        serde_json::json!({ "registry_key": "LU-1990-0001" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &death, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["revoked_credentials"], 1);

    let verify = RequestEnvelope::new(
        actor(),
        "certificate.verify",
        serde_json::json!({ "credential": credential }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["revoked"], true);
    assert_eq!(envelope.payload["verified"], false);
}

#[tokio::test]
async fn application_submit_requires_delegation() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Citizen"), ("LU-1990-0002", "Delegate")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let delegate = IdentityId::derive("LU-1990-0002");

    let submit = RequestEnvelope::new(
        actor(),
        "application.submit",
        serde_json::json!({ "registry_key": "LU-1990-0001", "service": "residence", "delegate_id": delegate }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &submit, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    let grant = RequestEnvelope::new(
        actor(),
        "delegation.grant",
        serde_json::json!({ "principal_id": subject, "delegate_id": delegate, "scope": ["application"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &submit, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
}

#[tokio::test]
async fn consent_grant_requires_delegation() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [
        ("LU-1990-0001", "Citizen"),
        ("LU-agency-1", "Agency"),
        ("LU-1990-0002", "Delegate"),
    ] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");
    let delegate = IdentityId::derive("LU-1990-0002");

    let grant = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": ["name"], "delegate_id": delegate }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    let delegation = RequestEnvelope::new(
        actor(),
        "delegation.grant",
        serde_json::json!({ "principal_id": subject, "delegate_id": delegate, "scope": ["consent"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &delegation, &token))
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &grant, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
}

#[tokio::test]
async fn lifeevent_retirement_and_tax_year() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);

    let retire = RequestEnvelope::new(
        actor(),
        "lifeevent.retirement",
        serde_json::json!({ "registry_key": "LU-1960-0001" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &retire, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(
        envelope.payload["credential"]["claims"]["status"],
        "retired"
    );

    let tax = RequestEnvelope::new(
        actor(),
        "lifeevent.tax_year",
        serde_json::json!({ "registry_key": "LU-1960-0001", "year": "2026" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &tax, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["credential"]["claims"]["year"], "2026");
}

#[tokio::test]
async fn data_exchange_requires_delegation() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [
        ("LU-1990-0001", "Citizen"),
        ("LU-agency-1", "Agency"),
        ("LU-agency-2", "DelegateOrg"),
    ] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");
    let delegate = IdentityId::derive("LU-agency-2");

    let consent = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": ["name"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &consent, &token))
        .await
        .unwrap();

    let exchange = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": "name", "delegate_id": delegate }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    let delegation = RequestEnvelope::new(
        actor(),
        "delegation.grant",
        serde_json::json!({ "principal_id": grantee, "delegate_id": delegate, "scope": ["data.exchange"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &delegation, &token))
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["response"]["value"], "Citizen");
}

#[tokio::test]
async fn citizen_key_and_self_sign() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let enroll = RequestEnvelope::new(
        actor(),
        "key.enroll",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "public_key_hex": public_key_hex }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &enroll, &token))
        .await
        .unwrap();

    let content = "contract v1";
    let digest = Sha256::digest(content.as_bytes());
    let signature = signing_key.sign(&digest);
    let signature_hex = hex::encode(signature.to_bytes());

    let sign_self = RequestEnvelope::new(
        actor(),
        "document.sign_self",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": content, "signature_hex": signature_hex }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign_self, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let bad = RequestEnvelope::new(
        actor(),
        "document.sign_self",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "tampered", "signature_hex": signature_hex }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &bad, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn payment_transfer_p2p() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Alice"), ("LU-1990-0002", "Bob")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let credit = RequestEnvelope::new(
        actor(),
        "payment.credit",
        serde_json::json!({ "to_id": IdentityId::derive("LU-1990-0001"), "amount": 1000, "currency": "EUR" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &credit, &token))
        .await
        .unwrap();
    let transfer = RequestEnvelope::new(
        actor(),
        "payment.transfer",
        serde_json::json!({ "from_id": IdentityId::derive("LU-1990-0001"), "to_id": IdentityId::derive("LU-1990-0002"), "amount": 500, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &transfer, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let list = RequestEnvelope::new(actor(), "transfer.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["transfers"].as_array().unwrap().len(), 1);
    assert_eq!(envelope.payload["transfers"][0]["amount"], 500);
}

#[tokio::test]
async fn data_verify_response() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Ada"), ("LU-agency-1", "Agency")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");

    let consent = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": ["name"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &consent, &token))
        .await
        .unwrap();

    let exchange = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": "name" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let response = envelope.payload["response"].clone();

    let verify = RequestEnvelope::new(
        actor(),
        "data.verify",
        serde_json::json!({ "response": response }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
}

#[tokio::test]
async fn data_exchange_signed_request() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Citizen"), ("LU-agency-1", "Agency")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let subject = IdentityId::derive("LU-1990-0001");
    let grantee = IdentityId::derive("LU-agency-1");

    let consent = RequestEnvelope::new(
        actor(),
        "consent.grant",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": ["name"] }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &consent, &token))
        .await
        .unwrap();

    let signing_key = SigningKey::from_bytes(&[0x24u8; 32]);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let enroll = RequestEnvelope::new(
        actor(),
        "key.enroll",
        serde_json::json!({ "subject_id": grantee, "public_key_hex": public_key_hex }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &enroll, &token))
        .await
        .unwrap();

    let scope = "name";
    let message = format!("{subject}|{grantee}|{scope}");
    let digest = Sha256::digest(message.as_bytes());
    let signature_hex = hex::encode(signing_key.sign(&digest).to_bytes());

    let exchange = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": scope, "signature_hex": signature_hex }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &exchange))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let bad = RequestEnvelope::new(
        actor(),
        "data.exchange",
        serde_json::json!({ "subject_id": subject, "grantee_id": grantee, "scope": scope, "signature_hex": hex::encode([0u8; 64]) }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &bad))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn key_revoke_and_rotate() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let key1 = SigningKey::from_bytes(&[0x01u8; 32]);
    let key2 = SigningKey::from_bytes(&[0x02u8; 32]);
    let subject = IdentityId::derive("LU-1990-0001");

    let enroll = RequestEnvelope::new(
        actor(),
        "key.enroll",
        serde_json::json!({ "subject_id": subject, "public_key_hex": hex::encode(key1.verifying_key().to_bytes()) }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &enroll, &token))
        .await
        .unwrap();

    let content = "doc";
    let digest = Sha256::digest(content.as_bytes());

    let sign1 = RequestEnvelope::new(
        actor(),
        "document.sign_self",
        serde_json::json!({ "subject_id": subject, "content": content, "signature_hex": hex::encode(key1.sign(&digest).to_bytes()) }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign1, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let rotate = RequestEnvelope::new(
        actor(),
        "key.rotate_citizen",
        serde_json::json!({ "subject_id": subject, "new_public_key_hex": hex::encode(key2.verifying_key().to_bytes()) }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &rotate, &token))
        .await
        .unwrap();

    // key1 is now revoked → rejected
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign1, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);

    // key2 signs → ok
    let sign2 = RequestEnvelope::new(
        actor(),
        "document.sign_self",
        serde_json::json!({ "subject_id": subject, "content": content, "signature_hex": hex::encode(key2.sign(&digest).to_bytes()) }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign2, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
}

#[tokio::test]
async fn payment_split_multi_party() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [
        ("LU-1990-0001", "Alice"),
        ("LU-1990-0002", "Bob"),
        ("LU-1990-0003", "Carol"),
    ] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let credit = RequestEnvelope::new(
        actor(),
        "payment.credit",
        serde_json::json!({ "to_id": IdentityId::derive("LU-1990-0001"), "amount": 1000, "currency": "EUR" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &credit, &token))
        .await
        .unwrap();
    let split = RequestEnvelope::new(
        actor(),
        "payment.split",
        serde_json::json!({
            "from_id": IdentityId::derive("LU-1990-0001"),
            "recipients": [
                { "to_id": IdentityId::derive("LU-1990-0002"), "amount": 300 },
                { "to_id": IdentityId::derive("LU-1990-0003"), "amount": 700 }
            ],
            "currency": "EUR"
        }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &split, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(
        envelope.payload["transfer_ids"].as_array().unwrap().len(),
        2
    );

    let list = RequestEnvelope::new(actor(), "transfer.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &list))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["transfers"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn payment_credit_and_balance() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Alice" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let credit = RequestEnvelope::new(
        actor(),
        "payment.credit",
        serde_json::json!({ "to_id": IdentityId::derive("LU-1990-0001"), "amount": 500, "currency": "EUR" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &credit, &token))
        .await
        .unwrap();

    let balance_req = RequestEnvelope::new(
        actor(),
        "ledger.balance",
        serde_json::json!({ "party_id": IdentityId::derive("LU-1990-0001"), "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &balance_req))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["balance"], 500);
}

#[tokio::test]
async fn payment_transfer_insufficient_funds() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Alice"), ("LU-1990-0002", "Bob")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let transfer = RequestEnvelope::new(
        actor(),
        "payment.transfer",
        serde_json::json!({ "from_id": IdentityId::derive("LU-1990-0001"), "to_id": IdentityId::derive("LU-1990-0002"), "amount": 500, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &transfer, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn document_qr_and_wallet_qr() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let sign = RequestEnvelope::new(
        actor(),
        "document.sign",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "hello" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let document_id = envelope.payload["document_id"]
        .as_str()
        .unwrap()
        .to_string();

    let qr = RequestEnvelope::new(
        actor(),
        "document.qr",
        serde_json::json!({ "document_id": document_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &qr))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let qr_svg = envelope.payload["qr"].as_str().unwrap();
    assert!(qr_svg.contains("<svg"), "QR should be an SVG: {qr_svg}");
}

#[tokio::test]
async fn payment_reserve_commit_release() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    for (key, name) in [("LU-1990-0001", "Alice"), ("LU-1990-0002", "Bob")] {
        let register = RequestEnvelope::new(
            actor(),
            "identity.register",
            serde_json::json!({ "registry_key": key, "display_name": name }),
        );
        let _ = app
            .clone()
            .oneshot(post_json_auth("/api/requests", &register, &token))
            .await
            .unwrap();
    }
    let alice = IdentityId::derive("LU-1990-0001");
    let bob = IdentityId::derive("LU-1990-0002");

    let credit = RequestEnvelope::new(
        actor(),
        "payment.credit",
        serde_json::json!({ "to_id": alice, "amount": 1000, "currency": "EUR" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &credit, &token))
        .await
        .unwrap();

    let reserve = RequestEnvelope::new(
        actor(),
        "payment.reserve",
        serde_json::json!({ "party_id": alice, "amount": 300, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &reserve, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let reservation_id = envelope.payload["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let balance_req = RequestEnvelope::new(
        actor(),
        "ledger.balance",
        serde_json::json!({ "party_id": alice, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &balance_req))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["available"], 700);

    let commit = RequestEnvelope::new(
        actor(),
        "payment.commit",
        serde_json::json!({ "reservation_id": reservation_id, "to_id": bob }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &commit, &token))
        .await
        .unwrap();

    let balance_req = RequestEnvelope::new(
        actor(),
        "ledger.balance",
        serde_json::json!({ "party_id": bob, "currency": "EUR" }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &balance_req))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["balance"], 300);
}

#[tokio::test]
async fn document_verify_qr() {
    let state = AppState::new();
    let token = session(&state);
    let app = router(state);
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let _ = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();

    let sign = RequestEnvelope::new(
        actor(),
        "document.sign",
        serde_json::json!({ "subject_id": IdentityId::derive("LU-1990-0001"), "content": "hello" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &sign, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let document_id = envelope.payload["document_id"]
        .as_str()
        .unwrap()
        .to_string();

    let qr = RequestEnvelope::new(
        actor(),
        "document.qr",
        serde_json::json!({ "document_id": document_id }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &qr))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    let payload = envelope.payload["payload"].as_str().unwrap().to_string();

    let verify = RequestEnvelope::new(
        actor(),
        "document.verify_qr",
        serde_json::json!({ "payload": payload }),
    );
    let response = app
        .clone()
        .oneshot(post_json("/api/requests", &verify))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.payload["verified"], true);
}

// --- role-based access control -------------------------------------------

#[tokio::test]
async fn citizen_role_is_denied_staff_actions() {
    let state = AppState::new();
    let token = state.grant_session_as("citizen1", Role::Citizen);
    let app = router(state);

    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);
    assert!(
        envelope.payload["reason"]
            .as_str()
            .unwrap()
            .contains("citizen")
    );

    // Citizen actions stay available to any authenticated operator.
    let notify = RequestEnvelope::new(
        actor(),
        "notification.send",
        serde_json::json!({ "channel": "sms", "to": "+352600000000", "message": "hello" }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &notify, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
}

#[tokio::test]
async fn registrar_can_register_identities_but_not_issue_certificates() {
    let state = AppState::new();
    let token = state.grant_session_as("registrar1", Role::Registrar);
    let app = router(state);

    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let subject = IdentityId::derive("LU-1990-0001");
    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": subject,
            "type": "ResidenceCertificate",
            "claims": {}
        }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);
}

#[tokio::test]
async fn admin_assigns_role_and_it_is_enforced() {
    let state = AppState::new();
    let admin = session(&state);
    let app = router(state.clone());

    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let set_role = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "issuer1", "role": "issuer" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &set_role, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    assert_eq!(envelope.payload["role"], "issuer");

    // issuer1 already has a recorded role, so a granted session keeps it.
    let issuer = state.grant_session("issuer1");
    let subject = IdentityId::derive("LU-1990-0001");
    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({ "subject_id": subject, "type": "ResidenceCertificate", "claims": {} }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &issue, &issuer))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let register_again = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0002", "display_name": "Grace" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register_again, &issuer))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);

    // The role change is part of the signed audit trail.
    let events = RequestEnvelope::new(actor(), "event.list", serde_json::json!({}));
    let response = app
        .oneshot(post_json("/api/requests", &events))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert!(
        envelope.payload["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "operator.role_set")
    );
}

#[tokio::test]
async fn operator_role_set_requires_admin() {
    let state = AppState::new();
    let token = state.grant_session_as("registrar1", Role::Registrar);
    let app = router(state);

    let escalate = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "registrar1", "role": "admin" }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &escalate, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);
}

#[tokio::test]
async fn auditor_lists_operators_but_cannot_change_roles() {
    let state = AppState::new();
    let admin = session(&state);
    let auditor = state.grant_session_as("auditor1", Role::Auditor);
    let app = router(state);

    let set_role = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "officer1", "role": "officer" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &set_role, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let list = RequestEnvelope::new(actor(), "operator.list", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &list, &auditor))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let operators = envelope.payload["operators"].as_array().unwrap();
    let role_of = |name: &str| {
        operators
            .iter()
            .find(|entry| entry["username"] == name)
            .map(|entry| entry["role"].clone())
    };
    assert_eq!(role_of("auditor1"), Some(serde_json::json!("auditor")));
    assert_eq!(role_of("officer1"), Some(serde_json::json!("officer")));
    assert_eq!(role_of("operator1"), Some(serde_json::json!("admin")));

    let set_role = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "auditor1", "role": "admin" }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &set_role, &auditor))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);
}

#[tokio::test]
async fn operator_role_set_rejects_unknown_role() {
    let state = AppState::new();
    let admin = session(&state);
    let app = router(state);

    let set_role = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "officer1", "role": "superuser" }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &set_role, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Rejected);
}

#[tokio::test]
async fn operator_roles_survive_restart() {
    let db = std::env::temp_dir().join(format!("egov-roles-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db);
    let state = AppState::open(&db).unwrap();
    let token = state.grant_session_as("registrar1", Role::Registrar);
    drop(state);

    let app = router(AppState::open(&db).unwrap());
    let register = RequestEnvelope::new(
        actor(),
        "identity.register",
        serde_json::json!({ "registry_key": "LU-1990-0001", "display_name": "Ada" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &register, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let issue = RequestEnvelope::new(
        actor(),
        "certificate.issue",
        serde_json::json!({
            "subject_id": IdentityId::derive("LU-1990-0001"),
            "type": "ResidenceCertificate",
            "claims": {}
        }),
    );
    let response = app
        .oneshot(post_json_auth("/api/requests", &issue, &token))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Forbidden);

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{}", db.display(), suffix));
    }
}

#[tokio::test]
async fn auth_me_exposes_operator_role() {
    let state = AppState::new();
    let auditor = state.grant_session_as("auditor1", Role::Auditor);
    let citizen = state.grant_session_as("citizen1", Role::Citizen);
    let app = router(state);

    let me = |token: String| {
        Request::builder()
            .uri("/auth/me")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };

    let response = app.clone().oneshot(me(auditor)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(json["username"], "auditor1");
    assert_eq!(json["role"], "auditor");

    let response = app.oneshot(me(citizen)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(json["username"], "citizen1");
    assert_eq!(json["role"], "citizen");
}

#[tokio::test]
async fn operator_list_marks_invited_operators_as_unregistered() {
    let state = AppState::new();
    let admin = session(&state);
    let app = router(state);

    // Pre-provision an operator before they register a passkey (invitation).
    let invite = RequestEnvelope::new(
        actor(),
        "operator.role_set",
        serde_json::json!({ "username": "registrar1", "role": "registrar" }),
    );
    let response = app
        .clone()
        .oneshot(post_json_auth("/api/requests", &invite, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);

    let list = RequestEnvelope::new(actor(), "operator.list", serde_json::json!({}));
    let response = app
        .oneshot(post_json_auth("/api/requests", &list, &admin))
        .await
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(envelope.status, Status::Ok);
    let operators = envelope.payload["operators"].as_array().unwrap();
    let entry = operators
        .iter()
        .find(|entry| entry["username"] == "registrar1")
        .unwrap();
    assert_eq!(entry["role"], "registrar");
    assert_eq!(entry["registered"], false);
}

#[tokio::test]
async fn operators_page_renders_role_management_ui() {
    let app = router(AppState::new());
    let response = app
        .oneshot(Request::get("/operators").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_string(response).await;
    assert!(html.contains("Operators and roles"));
    assert!(html.contains("operator.list"));
    assert!(html.contains("operator.role_set"));
    for role in [
        "admin",
        "registrar",
        "officer",
        "issuer",
        "auditor",
        "citizen",
    ] {
        assert!(
            html.contains(&format!("value=\"{role}\"")),
            "missing role option {role}"
        );
    }
}

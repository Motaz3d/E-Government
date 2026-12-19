use std::net::SocketAddr;

use axum::extract::DefaultBodyLimit;
use egov_server::ratelimit::RateLimits;
use egov_server::{AppState, router};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000);
    let db_path = std::env::var("EGOV_DB").unwrap_or_else(|_| "egov.db".to_string());

    let limits = RateLimits::from_env();
    let app = router(AppState::open(&db_path)?)
        .layer(DefaultBodyLimit::max(1_000_000))
        .layer(axum::middleware::from_fn_with_state(
            limits,
            egov_server::ratelimit::rate_limit,
        ));

    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!("listening on http://127.0.0.1:{port} (db: {db_path})");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

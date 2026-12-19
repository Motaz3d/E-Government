//! Per-IP fixed-window rate limiting with per-endpoint buckets (POC).
//!
//! Applied in `main.rs` as axum middleware. Limits are configured via
//! `RATE_LIMIT` (default bucket), `RATE_LIMIT_AUTH`, `RATE_LIMIT_API`,
//! `RATE_LIMIT_WEBHOOK`, and `RATE_LIMIT_WINDOW_SECS`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// A fixed-window rate limiter keyed by client IP.
pub struct RateLimiter {
    limit: u32,
    window: Duration,
    state: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            state: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = state.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Per-endpoint rate-limit buckets.
pub struct RateLimits {
    auth: RateLimiter,
    api: RateLimiter,
    webhook: RateLimiter,
    default: RateLimiter,
}

impl RateLimits {
    pub fn from_env() -> Arc<Self> {
        let window = Duration::from_secs(env_or("RATE_LIMIT_WINDOW_SECS", 60) as u64);
        Arc::new(Self {
            auth: RateLimiter::new(env_or("RATE_LIMIT_AUTH", 10), window),
            api: RateLimiter::new(env_or("RATE_LIMIT_API", 60), window),
            webhook: RateLimiter::new(env_or("RATE_LIMIT_WEBHOOK", 1000), window),
            default: RateLimiter::new(env_or("RATE_LIMIT", 200), window),
        })
    }

    fn for_path(&self, path: &str) -> &RateLimiter {
        if path.starts_with("/auth/") {
            &self.auth
        } else if path == "/api/requests" {
            &self.api
        } else if path == "/payments/webhook" {
            &self.webhook
        } else {
            &self.default
        }
    }
}

fn env_or(key: &str, default: u32) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Middleware: reject requests that exceed the per-IP limit for their endpoint.
pub async fn rate_limit(
    State(limits): State<Arc<RateLimits>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let key = addr.ip().to_string();
    let path = request.uri().path().to_string();
    if limits.for_path(&path).allow(&key) {
        next.run(request).await
    } else {
        (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_limit_per_key() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.allow("a"));
        assert!(limiter.allow("a"));
        assert!(!limiter.allow("a"));
        assert!(limiter.allow("b")); // different key unaffected
    }

    #[test]
    fn per_path_limits_are_independent() {
        let limits = RateLimits {
            auth: RateLimiter::new(1, Duration::from_secs(60)),
            api: RateLimiter::new(100, Duration::from_secs(60)),
            webhook: RateLimiter::new(100, Duration::from_secs(60)),
            default: RateLimiter::new(100, Duration::from_secs(60)),
        };
        assert!(limits.for_path("/auth/login/start").allow("ip"));
        assert!(!limits.for_path("/auth/login/start").allow("ip")); // auth limit (1) hit
        assert!(limits.for_path("/api/requests").allow("ip")); // api bucket is separate
    }
}

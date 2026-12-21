//! Small, local, read-only AI assistant layer.
//!
//! Talks to an OpenAI-compatible sidecar (llama.cpp `llama-server`, Ollama,
//! etc.), builds a role-scoped prompt, and parses a constrained JSON output
//! into either a natural-language reply or a proposed (read-only) action.

use egov_core::rbac::Role;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Read-only actions the assistant may propose for execution.
///
/// Mutating actions are deliberately excluded: the assistant is an
/// information/retrieval layer, never a state-mutating actor. State changes
/// stay with authenticated humans (or a future, explicitly approved flow).
pub const READONLY_ACTIONS: &[&str] = &[
    "identity.get",
    "identity.list",
    "application.get",
    "application.list",
    "certificate.list",
    "certificate.status_list",
    "certificate.verify",
    "wallet.list",
    "service.list",
    "service.get",
    "service.discover",
    "event.list",
    "event.get",
    "event.verify",
    "consent.get",
    "consent.list",
    "consent.check",
    "delegation.list",
    "delegation.check",
    "ledger.balance",
    "transfer.list",
    "document.verify",
    "document.verify_timestamp",
    "data.verify",
];

/// Returns true when `action` is in the read-only allow-list.
pub fn is_allowed_readonly(action: &str) -> bool {
    READONLY_ACTIONS.contains(&action)
}

/// Configuration for the OpenAI-compatible sidecar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    /// Base URL of the OpenAI-compatible API, e.g. `http://127.0.0.1:8080/v1`.
    pub endpoint: String,
    /// Model identifier understood by the sidecar, e.g. `qwen3:1.7b`.
    pub model: String,
    pub temperature: f32,
    pub max_tokens: u32,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            endpoint: std::env::var("EGOV_AI_ENDPOINT")
                .unwrap_or_else(|_| "http://127.0.0.1:8080/v1".to_string()),
            model: std::env::var("EGOV_AI_MODEL")
                .unwrap_or_else(|_| "qwen3:1.7b".to_string()),
            temperature: 0.2,
            max_tokens: 512,
        }
    }
}

#[derive(Debug, Error)]
pub enum AiError {
    #[error("sidecar unavailable: {0}")]
    Unavailable(String),
    #[error("sidecar HTTP error: {0}")]
    Http(String),
    #[error("sidecar payload error: {0}")]
    BadPayload(String),
}

/// Minimal OpenAI-compatible chat client (chat completions only).
pub struct SidecarClient {
    pub config: AiConfig,
}

impl SidecarClient {
    pub fn new(config: AiConfig) -> Self {
        Self { config }
    }

    /// Sends `system` + `user` and returns the assistant's text content.
    pub fn chat(&self, system: &str, user: &str) -> Result<String, AiError> {
        let url = format!(
            "{}/chat/completions",
            self.config.endpoint.trim_end_matches('/')
        );
        let body = serde_json::json!({
            "model": self.config.model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "stream": false,
        });

        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(120))
            .build();
        let response = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
            .map_err(|e| AiError::Unavailable(e.to_string()))?;

        let status = response.status();
        let text = response
            .into_string()
            .map_err(|e| AiError::Http(e.to_string()))?;
        if status != 200 {
            return Err(AiError::Http(format!("status {status}: {text}")));
        }

        let parsed: Value =
            serde_json::from_str(&text).map_err(|e| AiError::BadPayload(e.to_string()))?;
        let content = parsed
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::BadPayload("missing choices[0].message.content".to_string()))?;
        Ok(content.to_string())
    }
}

/// Builds the role-scoped system prompt that forces a single JSON object.
pub fn build_system_prompt(role: Role) -> String {
    let actions = READONLY_ACTIONS.join(", ");
    format!(
        "You are the assistant of an open sovereign e-government platform.\n\
You answer in the user's language (Arabic or English).\n\
You are READ-ONLY: you may only retrieve, list, or verify data. You never create, change, or delete anything.\n\
Respond with a single JSON object in exactly one of these two shapes:\n\
1) {{\"action\": \"<allowed action>\", \"params\": {{ ... required fields ... }}}}\n\
2) {{\"reply\": \"<your answer in the user's language>\"}}\n\
Allowed actions: {actions}\n\
The current user's role is: {role}.\n\
Choose an action only if it is clearly the right one and you know its required fields; otherwise reply with \"reply\".\n\
Output only the JSON object, nothing else.",
        actions = actions,
        role = role.as_str(),
    )
}

/// What the model asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum AssistantIntent {
    Action { action: String, params: Value },
    Reply(String),
}

/// Extracts the first balanced JSON object and parses it into an intent.
pub fn parse_intent(output: &str) -> Result<AssistantIntent, AiError> {
    let json = extract_json_object(output)
        .ok_or_else(|| AiError::BadPayload("no JSON object in model output".to_string()))?;
    let value: Value = serde_json::from_str(json).map_err(|e| AiError::BadPayload(e.to_string()))?;

    if let Some(action) = value.get("action").and_then(Value::as_str) {
        let params = value
            .get("params")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        Ok(AssistantIntent::Action {
            action: action.to_string(),
            params,
        })
    } else if let Some(reply) = value.get("reply").and_then(Value::as_str) {
        Ok(AssistantIntent::Reply(reply.to_string()))
    } else {
        Err(AiError::BadPayload(
            "object has neither 'action' nor 'reply'".to_string(),
        ))
    }
}

fn extract_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_action_intent() {
        let out = r#"{"action": "service.list", "params": {}}"#;
        let intent = parse_intent(out).unwrap();
        assert_eq!(
            intent,
            AssistantIntent::Action {
                action: "service.list".to_string(),
                params: Value::Object(serde_json::Map::new()),
            }
        );
    }

    #[test]
    fn parses_reply_intent() {
        let out = r#"ok {"reply": "مرحباً"}"#;
        let intent = parse_intent(out).unwrap();
        assert_eq!(intent, AssistantIntent::Reply("مرحباً".to_string()));
    }

    #[test]
    fn allow_list_is_readonly_and_known() {
        assert!(is_allowed_readonly("service.list"));
        assert!(is_allowed_readonly("certificate.status_list"));
        assert!(!is_allowed_readonly("payment.initiate"));
        assert!(!is_allowed_readonly("certificate.issue"));
    }

    #[test]
    fn default_config_reads_env() {
        let cfg = AiConfig::default();
        assert!(cfg.endpoint.starts_with("http://"));
        assert!(!cfg.model.is_empty());
    }
}

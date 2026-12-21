# AI Assistant (local, read-only)

A small, self-hosted assistant for citizens and officers. It is a natural-language
front-end over the existing `POST /api/requests` envelope.

## Principles

- **Local & sovereign.** The model runs on-premise (no external API, no data leaves the server).
- **Read-only.** It may only retrieve/list/verify data. It never mutates state.
- **Audited.** Every interaction is recorded as a signed `ai.assistant` event.
- **Role-aware.** The current role is injected into the prompt; the allow-list is fixed and read-only for everyone.

## Model (default)

- Qwen3-1.7B Instruct, GGUF Q4_K_M (~1.1 GB), Apache-2.0 weights.

## Run

1. Start the sidecar (OpenAI-compatible API on 127.0.0.1:8080):

   ```bash
   bash scripts/fetch-model.sh
   llama-server -m models/qwen3-1.7b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8080
   ```

   Or with Ollama: `ollama pull qwen3:1.7b && ollama run qwen3:1.7b`.

2. Start the platform:

   ```bash
   cargo run -p egov-server
   ```

3. Open `http://127.0.0.1:3000/ai` and ask a question.

## Configuration

- `EGOV_AI_ENDPOINT` — base URL of the OpenAI-compatible API (default `http://127.0.0.1:8080/v1`).
- `EGOV_AI_MODEL` — model identifier (default `qwen3:1.7b`; for llama.cpp use the alias you set with `--alias`).

## API

`POST /api/ai/assistant` with `{"message": "..."}` returns:

- `{"reply": "..."}` — a conversational answer, or
- `{"action": "...", "params": {...}, "status": "...", "result": {...}}` — when the assistant mapped the question to a read-only action and executed it through the normal authorization + audit path.

The read-only allow-list lives in `crates/egov-ai/src/lib.rs` (`READONLY_ACTIONS`).

## Extending (later)

- Fine-tune (LoRA) the small model on the platform's action schemas in Arabic + English.
- Add a human-approval gate for mutating actions (payments, certificate issuance).

## Services offered

- **Natural-language access** for citizens and officers in Arabic and English.
- **Guided retrieval** of a citizen's records and statuses via read-only actions
  (`application.get`, `application.list`, `certificate.list`, `certificate.status_list`,
  `certificate.verify`, `wallet.list`, `service.list`, `service.get`, `service.discover`,
  `event.list`, `event.get`, `event.verify`, `consent.*`, `delegation.*`, `ledger.balance`,
  `transfer.list`, `document.verify`, `document.verify_timestamp`, `data.verify`).
- **Service discovery** — explains what each service is, what it needs, and how to apply.
- **Verification** — checks certificates, signed documents, timestamps and data exchanges.
- **Role-aware help** — the current role is injected into the prompt so answers match the
  operator's permissions, while the action allow-list stays read-only for everyone.

## Value for e-government

- **Digital sovereignty** — the model runs on-premise; no citizen data leaves the server.
- **Safety by construction** — read-only, schema-checked, and routed through the same
  RBAC + signed event log as every other request (`ai.assistant` events).
- **Auditability** — every AI interaction is a signed, hash-chained event.
- **Inclusion** — citizens interact in plain language instead of JSON action names.
- **Low cost** — a 1.7B quantized model runs on modest hardware (≈1.1 GB, a few GB RAM).
- **Extensible** — the same layer can later add human-approved mutating actions
  (payments, certificate issuance) and LoRA fine-tuning on the platform's schemas.

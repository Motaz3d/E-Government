# E-Government — Open Sovereign Platform

**Mission:** An integrated, open-source software platform for e-government — compliant with the highest governance and security standards.

## Core principles
- Everything is a request/response (Unix philosophy applied to government).
- Identity is the primary key (the identity core).
- Every transaction is a signed, append-only event (audit by construction).
- Memory-safe by design — Rust.
- Compliance by design — eIDAS 2.0, W3C DID/VC, FIDO2, ISO 27001, CRA, NIS2, DORA, AI Act, WCAG 2.2 / EN 301 549, GDPR.

## Stack
- Rust (axum) + SSR (Maud/Askama) + HTMX; minimal TypeScript.
- Core: identity + request/response protocol + signed event log.
- Modules: identity/civil registry, offices/admin, students & certificates (Verifiable Credentials), hardware/procurement, workflows.

## Working cadence (spaced across days)
- **Mon / Wed / Fri** — Build session (90 min, 18:00).
- **Tue / Thu / Sat** — Light session (30 min, 18:00): read, review, small task.
- **Sun** — Weekly review (45 min, 18:00): update roadmap, commit, plan.
- Rule: never end a session without a **commit + push**.
- Import `e-gov-plan.ics` into Google Calendar (Settings → Import & export → Import).

## GitHub workflow (from terminal)
```bash
cd ~/Documents/work/E-Government
git add -A
git commit -m "session: <what I did>"
git push
# First time only:
# git remote add origin <REPO_URL>
# git push -u origin main
```

## AI workflow
- Now: **DeepSeek** (terminal CLI).
- Later: upgrade when funding arrives.
- Principle: **comparison always** — compare model outputs (Opus / Kimi / DeepSeek) on the same file to choose language, engineering, and provider.

## First 90 days (adjust as we go)
- **Weeks 1–2:** foundation — repo, axum + SSR skeleton, identity stub, request/response envelope.
- **Weeks 3–4:** signed event log + audit + first module POC (certificates as VC or office docs).
- **Weeks 5–8:** second module + tests + CI + SBOM.
- **Weeks 9–12:** compliance mapping + docs + funding dossier.

## Project layout
```
crates/
  egov-core/     # primitives: identity, request/response envelope, signed event log
  egov-server/   # axum + Maud SSR + HTMX web layer and JSON request API
  egov-ai/       # local, read-only AI assistant layer (sidecar client, prompt, action parsing)
```

## Run locally
```bash
cargo run -p egov-server          # http://127.0.0.1:3000 (PORT=… to override)
cargo test --workspace            # unit + integration tests
cargo clippy --workspace --all-targets -- -D warnings
```
Endpoints: `/` overview, `/identities` civil registry, `/applications` administrative workflow,
`/events` signed event log, `/certificates` issued credentials, `/auth` passkey sign-in,
`/healthz` status JSON, `POST /api/requests` envelope API, `/ai` AI assistant page,
`POST /api/ai/assistant` local AI assistant.

Environment:
- `EGOV_DB` — SQLite database path (default `egov.db`; identities, signed events, operators, sessions).
- `EGOV_KEY_PASSPHRASE` — passphrase for at-rest encryption of signing keys (Argon2id + AES-256-GCM).
- `EGOV_BOOTSTRAP_ADMIN` — operator username promoted to `admin` on startup when it has no recorded role (bootstrap for existing deployments; the first passkey operator registered on a fresh database becomes `admin` automatically).
- `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` — WebAuthn relying party (defaults `localhost` / `http://localhost:3000`).
- `EGOV_AI_ENDPOINT` — base URL of the OpenAI-compatible model sidecar (default `http://127.0.0.1:8080/v1`).
- `EGOV_AI_MODEL` — model identifier understood by the sidecar (default `qwen3:1.7b`).
- `PAYMENT_PROVIDER` — `mock` (default) | `sepa` (ISO 20022 pain.001 + IBAN validation) | `psd2` (skeleton) | `stripe` (PaymentIntent, test mode).
- `SEPA_CREDITOR_IBAN` / `SEPA_CREDITOR_NAME` — creditor details for the SEPA provider.
- `SEPA_GATEWAY_URL` — optional gateway endpoint to submit the pain.001 XML.
- `STRIPE_SECRET_KEY` — Stripe test-mode key for `PAYMENT_PROVIDER=stripe`.
- `PSP_WEBHOOK_SECRET` — shared HMAC secret for signed PSP webhooks (`POST /payments/webhook`).
- `TSA_URL` — RFC 3161 time-stamp authority endpoint for `document.rfc3161`.
- `GET /payments/export` — downloadable CSV of payments.
- `RATE_LIMIT` / `RATE_LIMIT_WINDOW_SECS` — per-IP default request rate limit (defaults 200 / 60s).
- `RATE_LIMIT_AUTH` / `RATE_LIMIT_API` / `RATE_LIMIT_WEBHOOK` — per-endpoint overrides (defaults 10 / 60 / 1000).
- Request body limit: 1 MB (`DefaultBodyLimit`).

API actions (`POST /api/requests`): `identity.register`, `identity.get`, `identity.list`,
`identity.link`, `event.list`, `event.get`, `event.verify`, `certificate.issue`,
`certificate.list`, `certificate.verify`, `certificate.status_list`, `certificate.revoke`,
`application.submit`, `application.transition`, `application.get`, `application.list`,
`consent.grant`, `consent.revoke`, `consent.get`, `consent.list`, `consent.check`,
`wallet.list`, `wallet.disclose`, `wallet.verify`,
`service.register`, `service.list`, `service.get`, `service.discover`,
`document.sign`, `document.sign_self`, `document.verify`, `document.timestamp`, `document.verify_timestamp`, `document.rfc3161`, `document.qr`, `document.verify_qr`,
`wallet.qr`, `wallet.verify_qr`, `data.exchange`, `data.verify`, `key.enroll`, `key.revoke`, `key.rotate_citizen`, `delegation.grant`, `delegation.revoke`, `delegation.list`, `delegation.check`,
`lifeevent.birth`, `lifeevent.marriage`, `lifeevent.relocation`, `lifeevent.death`,
`lifeevent.retirement`, `lifeevent.tax_year`,
`totp.enroll`, `totp.verify`, `notification.send`, `payment.initiate`, `payment.settle`,
`payment.refund`, `payment.transfer`, `payment.split`, `payment.credit`, `payment.reserve`, `payment.commit`, `payment.release`, `transfer.list`, `ledger.balance`, `payment.get`, `payment.list`, `payment.reconcile`, `payment.export`, `key.rotate`,
`operator.list`, `operator.role_set`.
Every request is recorded as an `audit.request` event (with the acting operator and role when authenticated).
Sensitive actions (`identity.register`, `identity.link`, `certificate.issue`,
`certificate.revoke`, `application.submit`, `application.transition`, `consent.grant`,
`consent.revoke`, `wallet.disclose`, `service.register`, `document.sign`, `document.sign_self`,
`document.rfc3161`, `key.enroll`, `key.revoke`, `key.rotate_citizen`,
`delegation.grant`, `delegation.revoke`, `lifeevent.birth`, `lifeevent.marriage`,
`lifeevent.relocation`, `lifeevent.death`, `lifeevent.retirement`, `lifeevent.tax_year`, `totp.enroll`,
`notification.send`, `payment.initiate`, `payment.settle`, `payment.refund`, `payment.transfer`, `payment.split`, `payment.credit`, `payment.reserve`, `payment.commit`, `payment.release`, `key.rotate`,
`operator.list`, `operator.role_set`)
require an `Authorization: Bearer <session>` header.

Roles (RBAC, `egov-core::rbac`): every authenticated operator has a role — `citizen`
(default; consent, wallet, payments, delegations, life events, notifications, TOTP),
`registrar` (`identity.register`, `identity.link`), `officer` (`application.transition`),
`issuer` (`certificate.issue`, `certificate.revoke`, `service.register`),
`auditor` (`operator.list`), or `admin` (everything, including `operator.role_set` and
`key.rotate`). Actions outside the caller's role return status `forbidden`. Roles are
assigned by an admin through `operator.role_set` (`{ "username": ..., "role": ... }`),
recorded in the signed event log as `operator.role_set`, and persisted in SQLite.
`GET /auth/me` reports the caller's `role`, and `operator.list` entries carry
`registered` (whether the operator has registered a passkey yet).

Web UI: `/applications` has a submit form and per-row workflow buttons (uses the session
token from `/auth`); `/certificates` shows each credential's status (active / revoked);
`/wallet` lists a subject's credentials by DID; `/operators` lists operators with their
roles and lets an admin assign roles — including pre-provisioning a username before its
passkey is registered (invitation path: the assigned role applies on registration).

Modules: **civil registry** (identities), **certificates** (W3C Verifiable Credentials),
**applications** (event-sourced administrative workflow: submitted → in_review → approved/rejected;
approval auto-issues a `ServiceCertificate`), **consent** (purpose/period-scoped data sharing),
**wallet** (per-subject credentials + selective disclosure), **payments** (PSP adapter — mock provider now,
SEPA Instant / PSD2 / Stripe next), **TOTP** (RFC 6238), **notifications** (SMS/email/push channels)
and **roles** (RBAC for operators: registrar / officer / issuer / auditor / admin).

SBOM: CI generates CycloneDX JSON (`cargo cyclonedx`) and uploads it as an artifact.

Docs: [compliance](docs/compliance.md) · [funding](docs/funding.md) · [payment runbook](docs/payment-runbook.md) · [audit readiness](docs/audit-readiness.md) · [AI assistant](docs/ai-assistant.md).

Passkey auth (`/auth` page): `POST /auth/register/start`, `POST /auth/register/finish/{username}`,
`POST /auth/login/start/{username}`, `POST /auth/login/finish/{username}`, `GET /auth/me`
(returns the operator's `username`, `role`, and `linked_identity`).

Manual browser test (passkeys require a real authenticator):
1. `cargo run -p egov-server` then open http://localhost:3000/auth
2. Register a passkey (Touch ID / Windows Hello / security key), then sign in.
3. Link the operator to a civil identity: `POST /api/requests` with action `identity.link`
   and the session token — mirroring the EU Digital Identity Wallet binding (eIDAS-lite).

## AI Assistant (local, read-only)

A small, self-hosted assistant lets **citizens and officers** talk to the platform in plain Arabic or English. It is a natural-language front-end over `POST /api/requests`: the model never touches the database — it only proposes a request that the server authorizes and audits like any other.

**What the model offers (services):**
- **Ask in your language.** A citizen asks "ما حالة طلبي؟" / "What is the status of my application?" instead of learning action names and JSON.
- **Guided retrieval.** The assistant maps the question to a read-only action (`application.get`, `certificate.status_list`, `wallet.list`, `service.discover`, `event.verify`, …) and returns the result.
- **Service discovery.** Explains which services exist, what they need, and how to apply.
- **Verification.** Checks certificates, signed documents, timestamps and data exchanges.
- **Officer help.** Officers get the same read-only assistant scoped by their role to find records and verify data faster.

**Why it matters for e-government:**
- **Sovereign & local.** Runs on-premise (Qwen3-1.7B, GGUF Q4, ~1.1 GB) — no data leaves the server, no external API.
- **Safe by construction.** Read-only allow-list; every AI action goes through the existing RBAC + signed event log (tagged `ai.assistant`); it cannot mutate state.
- **Auditable.** Every interaction is a signed, hash-chained event.
- **Inclusive.** Lowers the technical/literacy barrier (natural language, Arabic + English) and supports WCAG-friendly access.
- **Cheap.** A small quantized model runs on modest hardware.

Run it: `bash scripts/fetch-model.sh`, start `llama-server` (or Ollama) on `127.0.0.1:8080`, then `cargo run -p egov-server` and open `/ai`. See [docs/ai-assistant.md](docs/ai-assistant.md).

## License
[EUPL-1.2](LICENSE) — European Union Public Licence v1.2 (free/libre, strong copyleft, EU-governance friendly).

## Work from terminal
```bash
cd ~/Documents/work/E-Government
deepseek
```
Read this file first, pick today's task, commit + push when done.

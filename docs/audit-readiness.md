# Audit / DPIA Review Readiness

Hand-over checklist for a formal accessibility audit and a DPIA/threat-model
specialist review. Everything is in-repo; the reviewer needs no setup beyond
reading these files (and optionally running the project).

## 1. Documents (evidence)

| Document | Covers |
|---|---|
| `docs/compliance.md` | feature ↔ regulation matrix (eIDAS 2.0, GDPR, NIS2, CRA, PSD2, ISO 27001, WCAG) |
| `docs/dpia.md` | GDPR Art. 35 structure + risk table |
| `docs/threat-model.md` | STRIDE model, assets, trust boundaries, mitigations |
| `docs/accessibility.md` | WCAG 2.2 gap analysis |
| `docs/incident-response.md` | NIS2 Art. 21 plan |
| `docs/payment-runbook.md` | how to exercise payments |
| `docs/funding.md` | dossier |

## 2. Code / architecture evidence

- `crates/egov-core` — identity, event log, VC/StatusList2021, TOTP, payments, IBAN.
- `crates/egov-server` — axum/Maud/HTMX, WebAuthn, storage, ratelimit, webhook.
- `Cargo.lock` + CycloneDX SBOM (CI artifact) — supply chain.

## 3. Controls to demonstrate

- Audit by construction: `event.verify` (hash chain), `audit.request` per request.
- Strong auth: WebAuthn/passkeys, session gating of sensitive actions.
- Encryption at rest: Argon2id + AES-256-GCM (`EGOV_KEY_PASSPHRASE`).
- Rate limiting + 1 MB body limit.
- Signed webhooks (HMAC-SHA256, constant-time).
- Key rotation (`key.rotate`), revocation (`certificate.revoke` + StatusList2021).

## 4. How to verify

```bash
cargo test --workspace          # 56 tests
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p egov-server        # http://localhost:3000
```

## 5. What the reviewer must still supply

- Accessibility: run a screen-reader + keyboard pass, and contrast checks (external tooling).
- DPIA/threat: professional sign-off on residual risks and any jurisdiction-specific points.

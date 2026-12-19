# Threat Model

STRIDE-based threat model for the E-Government platform (CRA / ISO 27001 A.12.6).

## Assets

1. Signing keys (event log, credential issuance).
2. Civil identity data (DIDs, display names).
3. Signed event log (audit integrity).
4. Credentials (VCs) and their revocation state.
5. Operator sessions and passkeys.

## Threats & mitigations

| # | Threat (STRIDE) | Asset | Mitigation | Status |
|---|---|---|---|---|
| T1 | Spoofing — forged identity | 2,4 | IdentityId derives from registry key; VCs signed Ed25519 | done |
| T2 | Tampering — altered events/credentials | 3,4 | hash-chained Ed25519-signed log; VC proof; StatusList2021 | done |
| T3 | Repudiation — operator denies action | 3 | `audit.request` for every request; linked identity | done |
| T4 | Information disclosure — key theft | 1 | encryption at rest (Argon2id + AES-256-GCM), rotation | done |
| T5 | Denial of service | all | rate limiting, resource limits | TODO |
| T6 | Elevation of privilege — forged session | 5 | passkey auth; session tokens; sensitive-action gating | done |
| T7 | Replay — old WebAuthn challenge | 5 | challenge state stored server-side, single-use | done |
| T8 | SIM-swap / SMS interception | — | prefer WebAuthn/TOTP; SMS as last resort | note |

## Trust boundaries

- Browser ↔ server (HTTPS required in production; WebAuthn needs secure context).
- Server ↔ SQLite (local file; permissions + OS-level isolation).
- Server ↔ PSP / SMS / email providers (outbound; webhooks must be signature-verified).

## Assumptions

- The operator's browser is not compromised.
- The signing-key passphrase (`EGOV_KEY_PASSPHRASE`) is kept secret; dev default is a
  warning only.
- SQLite file is protected by filesystem permissions.

## Next steps

- Rate limiting, CSRF protection for state-changing web endpoints, and request-size limits.
- Webhook signature verification for PSP notifications.
- Move signing keys to a KMS/HSM in production.

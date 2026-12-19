# Data Protection Impact Assessment (DPIA)

Template/initial DPIA for the E-Government platform (GDPR Art. 35). Fill in
per deployment; this is the assessment structure, not legal advice.

## 1. Description of processing

- Personal data: national registry key (used only transiently to derive a
  `did:egov:` identifier; only a truncated SHA-256 digest is stored), display
  name, event log (audit trail), credentials, operator usernames/passkeys.
- Purposes: civil registry, credential issuance, administrative workflow,
  authentication, payments, audit.

## 2. Necessity & proportionality (Art. 5)

- **Data minimisation:** registry key is never stored — only its digest.
- **Purpose limitation:** each module stores only what its workflow needs.
- **Accountability:** the signed event log is a built-in record (Art. 5(2), Art. 30).

## 3. Risks to individuals

| Risk | Likelihood | Severity | Mitigation |
|---|---|---|---|
| Unauthorised access to identities | Low | High | WebAuthn/passkeys, session auth, access control |
| Linkage of pseudonymous DIDs | Medium | Medium | truncated digest, no raw key stored |
| Data breach of the audit log | Low | High | encryption at rest (keys), signed append-only log |
| Loss of signing keys | Low | High | encrypted at rest, rotation, KMS/HSM (next) |

## 4. Measures

- Strong authentication (FIDO2), session tokens, sensitive-action gating.
- Encryption at rest (Argon2id + AES-256-GCM) for signing keys.
- Audit by construction; CycloneDX SBOM in CI.
- Memory-safe implementation (Rust).

## 5. Consultation & review

- Consult the Data Protection Officer (DPO) before production use.
- Review annually or on material change (new modules, new processors, cross-border).

## 6. Residual risks & decisions

- TOTP secrets are currently in-memory (POC) — production must encrypt at rest.
- Notifications/Payments processors must be listed in the record of processing.
- To be completed: retention schedule, right-to-erasure procedure.

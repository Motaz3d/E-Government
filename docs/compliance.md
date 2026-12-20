# Compliance Mapping

Mapping of platform features to the regulations and standards this project
targets. This is a living document; each row is traceable to code.

## Regulations & standards

| Abbr | Name | Scope |
|---|---|---|
| eIDAS 2.0 | EU Regulation on digital identity (2024/1183) | EU Digital Identity Wallet, PID, QEAA |
| GDPR | EU 2016/679 | personal data protection |
| NIS2 | EU 2022/2555 | cybersecurity of essential services |
| CRA | Cyber Resilience Act | secure-by-design software |
| PSD2 | EU 2015/2366 | payment services, Strong Customer Authentication |
| ISO 27001 | information security management | Annex A controls |
| WCAG 2.2 / EN 301 549 | accessibility | digital accessibility |

## Feature → requirement matrix

| Feature | eIDAS 2.0 | GDPR | NIS2 | ISO 27001 | WCAG 2.2 |
|---|---|---|---|---|---|
| Civil registry identities (`did:egov:`) | PID / attestations (Art. 3) | Art. 5(1)(c) data minimisation (only digest stored) | — | A.8.1 asset inventory | 1.3.1 info & relationships |
| Request/response envelope | trusted service transactions | Art. 5(2) accountability | incident traceability | A.12.4 logging | — |
| Signed event log (audit) | — | Art. 5(2), Art. 30 records | Art. 21 security measures | A.12.4, A.16 investigation | — |
| Ed25519 signatures | QEAA cryptography | Art. 32 security of processing | crypto agility | A.10.1 key management | — |
| Key encryption at rest (Argon2id + AES-GCM) | — | Art. 32(1)(a) encryption | Art. 21(2)(a) | A.10.1, A.8.12 | — |
| Key rotation | crypto agility | — | Art. 21(2)(c) | A.10.1.2 | — |
| WebAuthn/passkeys | strong user auth, wallet binding | Art. 32 | Art. 21 | A.9.4 access control | — |
| Operator → civil identity link | PID binding (wallet) | Art. 5(1)(b) purpose limitation | — | A.9.2 | — |
| Role-based access control (`egov-core::rbac`) | trusted service roles | Art. 32 least privilege | Art. 21(2)(e) | A.9.2, A.9.4, A.5.15 | — |
| Verifiable Credentials | QEAA issuance/verification | Art. 5(1)(c) minimisation | — | A.8.2 classification | — |
| StatusList2021 revocation | status of PID/QEAA | Art. 17 right to erasure (analog) | — | — | — |
| Administrative applications | trust service workflows | Art. 5(1)(b) | — | A.12 logging | 3.3.2 labels/instructions |
| Payments (future) | QEAA + SCA | Art. 5, Art. 30 | Art. 21 | A.12, A.10 | — |
| SMS/OTP (future) | SCA fallback | Art. 32 | — | A.9.4 | — |

## Evidence & controls

- **Audit by construction:** every mutation is a signed, hash-chained event (ISO 27001 A.12.4, GDPR Art. 5(2), NIS2 Art. 21).
- **Strong auth by default:** WebAuthn/FIDO2 passkeys (PSD2 SCA, eIDAS 2.0).
- **Least privilege:** operators hold a role (`citizen`, `registrar`, `officer`, `issuer`, `auditor`, `admin`); staff actions outside the role return `forbidden`, and every role change is a signed `operator.role_set` event (ISO 27001 A.5.15, A.9.2).
- **Memory safety:** Rust (CRA secure-by-design).
- **Data minimisation:** only a truncated SHA-256 digest of the registry key is stored, never the key.
- **Supply chain:** CycloneDX SBOM generated in CI (NIS2/CRA).
- **Encryption:** signing keys encrypted at rest (Argon2id + AES-256-GCM).

## Gaps & evidence documents

- DPIA → [dpia.md](dpia.md) (GDPR Art. 35).
- Threat model → [threat-model.md](threat-model.md) (CRA, ISO 27001 A.12.6).
- Accessibility gap analysis → [accessibility.md](accessibility.md) (WCAG 2.2 / EN 301 549).
- Incident response plan → [incident-response.md](incident-response.md) (NIS2 Art. 21).

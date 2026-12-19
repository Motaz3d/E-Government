# Funding Dossier

Open Sovereign E-Government Platform — a memory-safe (Rust), open-source,
audit-by-construction platform for government services.

## 1. Problem

Government digital services are typically built as closed, siloed, vendor-locked
systems. This creates:

- High licensing/exit costs and vendor lock-in.
- Opaque audit trails (hard to prove "who did what, when").
- Weak identity assurance and siloed credentials.
- Compliance retrofitted instead of designed in (GDPR, eIDAS, NIS2, ISO 27001).

## 2. Solution

An open platform where **every interaction is a request/response** and **every
state change is a signed, append-only event**:

- **Identity-first** (`did:egov:`), keyed by a digest of the registry number.
- **Verifiable Credentials** (W3C VC) with signed **StatusList2021** revocation.
- **Passkey (FIDO2/WebAuthn)** authentication → PSD2 SCA and eIDAS 2.0 wallet.
- **Rust** end-to-end → memory safety (CRA), low operating cost.
- **SQLite + encrypted-at-rest keys** (Argon2id + AES-256-GCM).
- **CycloneDX SBOM** in CI → supply-chain transparency.

## 3. Market / audience

- Small-to-medium EU municipalities and agencies (Luxembourg, Finland, and the
  wider EU) needing auditable, GDPR/eIDAS-compliant services.
- Civil-society and open-government initiatives favouring sovereign, reusable code.

## 4. Status (Dec 2026)

- Foundation + 3 modules implemented (civil registry, certificates/VC,
  administrative applications workflow), passkey auth, revocation, SBOM.
- 37 automated tests, CI green (fmt + clippy + tests + SBOM).
- EUPL-1.2 licensed.

## 5. Roadmap (next 90 days)

1. Notifications + TOTP/OTP (transaction confirmation).
2. Payments module (mock PSP → SEPA Instant / PSD2).
3. Compliance mapping completion + DPIA + threat model.
4. Accessibility audit (WCAG 2.2) and pilot with a partner municipality.

## 6. Funding need & sources

| Item | Estimate | Note |
|---|---|---|
| Engineering (part-time, 6 months) | placeholder | to be filled |
| Security audit / pentest | placeholder | CRA/ISO 27001 A.12.6 |
| Accessibility audit | placeholder | WCAG 2.2 AA |
| Pilot integration | placeholder | partner municipality |

Candidate sources (EU, founder holds Finnish + Luxembourgish citizenship → full
EU eligibility):

- **EU Digital Europe Programme** (eGovernment, cybersecurity).
- **Horizon Europe** (open source, trustworthy digital identity / EUDI Wallet).
- **European Structural & Investment Funds** (digital government).
- National funds: Luxembourg **GovTech / Digital Luxembourg**, Finland
  **Business Finland / Finnish eGovernment**.
- **NLnet Foundation** (NGI — open source, digital sovereignty, self-sovereign identity).

## 7. Open questions

- Primary pilot use-case (civil registry certificate? residence permit?).
- Revenue model (open-core support/operations vs. fully free).
- Legal entity / host institution for grant applications.

# Incident Response Plan (NIS2 Art. 21)

Initial incident response plan for the E-Government platform. To be adopted and
exercised before production; tailor contacts and thresholds per deployment.

## 1. Objectives

- Detect, contain, and recover from security incidents.
- Preserve the signed event log (forensic integrity).
- Report to authorities and affected parties per NIS2 / GDPR (72h for personal
  data breaches under GDPR Art. 33).

## 2. Roles

| Role | Responsibility |
|---|---|
| Incident coordinator | triage, coordination, reporting |
| Technical responder | containment, forensics, recovery |
| Legal / DPO | GDPR breach assessment, regulator notification |
| Comms | affected-party and public communication |

## 3. Incident classification

| Severity | Example | Response time |
|---|---|---|
| Critical | key compromise, mass data breach, platform outage | immediate |
| High | single-account takeover, payment fraud | < 4h |
| Medium | suspicious activity, minor misconfiguration | < 24h |
| Low | informational | next business day |

## 4. Response phases

1. **Detect** — alerting on failed signature checks, auth failures, chain-verify
   failures, and abnormal payment volume.
2. **Contain** — rotate affected keys (`key.rotate`), revoke credentials
   (`certificate.revoke`), revoke sessions, block the affected operator.
3. **Eradicate** — identify and fix root cause; patch; redeploy.
4. **Recover** — restore service; verify the event chain (`event.verify`).
5. **Lessons learned** — update threat model and controls.

## 5. Platform-specific controls

- **Key compromise:** rotate issuance keys via `key.rotate`; the event chain
  remains verifiable (key-versioned history is a follow-up).
- **Fraudulent payment:** the PSP webhook is HMAC-signed; refund via
  `payment.refund` and record a `payment.refunded` event.
- **Integrity check:** `event.verify` confirms the hash chain is intact.

## 6. Reporting

- NIS2: report significant incidents to the competent authority without undue delay.
- GDPR: notify the supervisory authority within 72h where a personal-data breach
  is likely to result in a risk (Art. 33).

## 7. Exercising

- Run a tabletop exercise quarterly; test key rotation and chain recovery.

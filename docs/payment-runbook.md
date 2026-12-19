# Payment Runbook — running a real test payment

The adapter is implemented; a real run only needs credentials. Steps below.

## A. Stripe (fastest to try)

1. Create a Stripe account and copy a **test-mode secret key** (`sk_test_…`) from the dashboard.
2. Run the server:
   ```bash
   PAYMENT_PROVIDER=stripe STRIPE_SECRET_KEY=sk_test_... cargo run -p egov-server
   ```
3. Obtain a session token (register a passkey at http://localhost:3000/auth, then sign in).
4. Initiate a payment (the mock-free path hits Stripe and returns a `pi_…` id):
   ```bash
   curl -X POST http://127.0.0.1:3000/api/requests \
     -H 'Authorization: Bearer <session>' -H 'Content-Type: application/json' \
     -d '{"id":"<uuid>","actor":"did:egov:00000000000000000000000000000000",
          "action":"payment.initiate",
          "payload":{"payer_id":"did:egov:<hex>","amount":5000,"currency":"eur"},
          "issued_at":"<now>"}'
   ```
   Response: `{"status":"authorized","provider_ref":"pi_..."}`.

## B. SEPA (bank gateway)

1. Set creditor details and (optionally) a gateway endpoint:
   ```bash
   PAYMENT_PROVIDER=sepa \
     SEPA_CREDITOR_IBAN=LU280019400644750000 \
     SEPA_CREDITOR_NAME=E-Government \
     SEPA_GATEWAY_URL=https://gateway.example/pain001 \
     cargo run -p egov-server
   ```
2. Initiate a payment with `"iban":"<payer IBAN>"` in the payload. The provider validates
   IBANs and POSTs a `pain.001.001.03` XML to `SEPA_GATEWAY_URL`.

## C. Webhook (settlement confirmation)

The PSP confirms settlement/failure by POSTing to `/payments/webhook`:

```bash
# signature = hex(HMAC-SHA256(PSP_WEBHOOK_SECRET, body))
curl -X POST http://127.0.0.1:3000/payments/webhook \
  -H 'Content-Type: application/json' -H "X-Signature: <hex>" \
  -d '{"payment_id":"<uuid>","status":"settled","provider_ref":"pi_..."}'
```

## What blocks a live run

- `STRIPE_SECRET_KEY` (a real `sk_test_…` key).
- For SEPA: the gateway URL + any gateway-specific auth/signing, and a sandbox account.

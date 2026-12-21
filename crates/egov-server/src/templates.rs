//! Server-side rendered pages (Maud) and HTMX fragments.

use std::collections::HashSet;

use egov_core::application::Application;
use egov_core::event_log::SignedEvent;
use egov_core::identity::{Identity, IdentityId};
use egov_core::payment::Payment;
use egov_core::rbac::Role;
use egov_core::vc::SignedCredential;
use maud::{DOCTYPE, Markup, PreEscaped, html};

const CSS: &str = r#"
:root {
  --bg: #f6f7f9;
  --surface: #ffffff;
  --text: #14181f;
  --muted: #5b6675;
  --border: #dfe3ea;
  --accent: #1d4ed8;
  --ok: #15803d;
  --bad: #b91c1c;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.5;
}
header {
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
nav {
  max-width: 960px;
  margin: 0 auto;
  padding: 0.9rem 1.25rem;
  display: flex;
  gap: 1.5rem;
  align-items: center;
}
nav .brand { font-weight: 700; letter-spacing: 0.02em; margin-right: auto; }
nav a { color: var(--text); text-decoration: none; }
nav a:hover { color: var(--accent); }
main { max-width: 960px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
h1 { font-size: 1.6rem; margin: 0 0 0.5rem; }
h2 { font-size: 1.1rem; margin: 2rem 0 0.75rem; }
p.lead { color: var(--muted); margin-top: 0; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.1rem;
}
.card .label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
.card .value { font-size: 1.6rem; font-weight: 600; margin-top: 0.2rem; }
.card h2 { margin-top: 0; }
.card label { display: block; margin-top: 0.6rem; font-size: 0.85rem; color: var(--muted); }
.card input { margin-top: 0.25rem; width: 100%; }
.card button { margin-top: 0.9rem; }
.ok { color: var(--ok); }
.bad { color: var(--bad); }
table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 0.55rem 0.75rem; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
th { background: #f0f2f6; color: var(--muted); font-weight: 600; }
tr:last-child td { border-bottom: none; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
form.inline { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: flex-end; margin-bottom: 1.25rem; }
form.inline label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.85rem; color: var(--muted); }
input[type="text"], select {
  padding: 0.5rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 0.9rem;
  min-width: 220px;
}
select { min-width: 140px; }
button {
  padding: 0.55rem 1rem;
  border: none;
  border-radius: 6px;
  background: var(--accent);
  color: #fff;
  font-size: 0.9rem;
  cursor: pointer;
}
button:hover { filter: brightness(1.08); }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
pre {
  background: #101418;
  color: #e6edf3;
  padding: 1rem;
  border-radius: 10px;
  overflow-x: auto;
  font-size: 0.82rem;
}
.empty { color: var(--muted); font-style: italic; }
#auth-status, #app-status, #op-status { margin-top: 1rem; font-weight: 600; }
td select { margin-right: 0.5rem; }
"#;

const AUTH_JS: &str = r#"
function b64urlToBuf(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}
function bufToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function setStatus(msg, data) {
  document.getElementById('auth-status').textContent = msg;
  document.getElementById('auth-result').textContent = data ? JSON.stringify(data, null, 2) : '';
}
async function registerPasskey() {
  const username = document.getElementById('reg-username').value.trim();
  const display_name = document.getElementById('reg-display').value.trim() || username;
  if (!username) { setStatus('Enter a username'); return; }
  try {
    const start = await fetch('/auth/register/start', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ username, display_name })
    });
    const ccr = await start.json();
    if (!start.ok) { setStatus('Registration start failed', ccr); return; }
    const pk = ccr.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    if (pk.excludeCredentials) pk.excludeCredentials = pk.excludeCredentials.map(c => ({ ...c, id: b64urlToBuf(c.id) }));
    const cred = await navigator.credentials.create({ publicKey: pk });
    const payload = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject)
      }
    };
    const finish = await fetch('/auth/register/finish/' + encodeURIComponent(username), {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    const result = await finish.json();
    if (finish.ok) setStatus('Passkey registered for ' + username, result);
    else setStatus('Registration failed', result);
  } catch (err) { setStatus('Error: ' + err.message); }
}
async function loginPasskey() {
  const username = document.getElementById('login-username').value.trim();
  if (!username) { setStatus('Enter a username'); return; }
  try {
    const start = await fetch('/auth/login/start/' + encodeURIComponent(username), { method: 'POST' });
    const rcr = await start.json();
    if (!start.ok) { setStatus('Login start failed', rcr); return; }
    const pk = rcr.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.allowCredentials) pk.allowCredentials = pk.allowCredentials.map(c => ({ ...c, id: b64urlToBuf(c.id) }));
    const cred = await navigator.credentials.get({ publicKey: pk });
    const response = {
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      authenticatorData: bufToB64url(cred.response.authenticatorData),
      signature: bufToB64url(cred.response.signature)
    };
    if (cred.response.userHandle) response.userHandle = bufToB64url(cred.response.userHandle);
    const payload = { id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type, response };
    const finish = await fetch('/auth/login/finish/' + encodeURIComponent(username), {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    const result = await finish.json();
    if (finish.ok) {
      localStorage.setItem('egov_session', result.session_token);
      await showCurrentSession();
    } else setStatus('Login failed', result);
  } catch (err) { setStatus('Error: ' + err.message); }
}
async function showCurrentSession() {
  const token = localStorage.getItem('egov_session');
  if (!token) return;
  try {
    const resp = await fetch('/auth/me', { headers: { 'Authorization': 'Bearer ' + token } });
    if (!resp.ok) { localStorage.removeItem('egov_session'); return; }
    const me = await resp.json();
    setStatus('Signed in as ' + me.username + ' (' + me.role + ')', me);
  } catch (err) { setStatus('Error: ' + err.message); }
}
showCurrentSession();
"#;

const APPLICATIONS_JS: &str = r#"
function appStatus(msg) {
  const el = document.getElementById('app-status');
  if (el) el.textContent = msg;
}
async function egovSend(action, payload) {
  const token = localStorage.getItem('egov_session');
  if (!token) { appStatus('Sign in at /auth first to get a session token.'); return null; }
  const body = {
    id: crypto.randomUUID(),
    actor: 'did:egov:00000000000000000000000000000000',
    action: action,
    payload: payload,
    issued_at: new Date().toISOString()
  };
  const resp = await fetch('/api/requests', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: JSON.stringify(body)
  });
  const data = await resp.json();
  if (data.status === 'ok') return data;
  appStatus('Rejected: ' + ((data.payload && data.payload.reason) || data.status));
  return null;
}
async function submitApplication() {
  const registry_key = document.getElementById('app-registry-key').value.trim();
  const service = document.getElementById('app-service').value.trim() || 'general';
  if (!registry_key) { appStatus('Enter a registry key.'); return; }
  const data = await egovSend('application.submit', { registry_key: registry_key, service: service, data: {} });
  if (data) location.reload();
}
async function transitionApplication(id, to) {
  const data = await egovSend('application.transition', { application_id: id, to: to });
  if (data) location.reload();
}
async function payFee(applicationId, payerId) {
  const data = await egovSend('payment.initiate', { payer_id: payerId, amount: 2500, currency: 'EUR', reference: applicationId });
  if (data) location.reload();
}
"#;

const OPERATORS_JS: &str = r#"
function opStatus(msg) {
  const el = document.getElementById('op-status');
  if (el) el.textContent = msg;
}
async function opMe() {
  const token = localStorage.getItem('egov_session');
  if (!token) return null;
  const resp = await fetch('/auth/me', { headers: { 'Authorization': 'Bearer ' + token } });
  if (!resp.ok) return null;
  return await resp.json();
}
async function opSend(action, payload) {
  const token = localStorage.getItem('egov_session');
  if (!token) { opStatus('Sign in at /auth first to get a session token.'); return null; }
  const body = {
    id: crypto.randomUUID(),
    actor: 'did:egov:00000000000000000000000000000000',
    action: action,
    payload: payload,
    issued_at: new Date().toISOString()
  };
  const resp = await fetch('/api/requests', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: JSON.stringify(body)
  });
  const data = await resp.json();
  if (data.status === 'ok') return data.payload;
  opStatus('Rejected: ' + ((data.payload && data.payload.reason) || data.status));
  return null;
}
async function setRole(username, role) {
  const result = await opSend('operator.role_set', { username: username, role: role });
  if (result) {
    opStatus('Role for ' + result.username + ' set to ' + result.role);
    loadOperators();
  }
}
async function assignRole() {
  const username = document.getElementById('op-username').value.trim();
  const role = document.getElementById('op-role').value;
  if (!username) { opStatus('Enter a username.'); return; }
  const result = await opSend('operator.role_set', { username: username, role: role });
  if (result) {
    opStatus('Invited ' + result.username + ' as ' + result.role);
    document.getElementById('op-username').value = '';
    loadOperators();
  }
}
async function loadOperators() {
  const me = await opMe();
  const isAdmin = !!me && me.role === 'admin';
  document.getElementById('op-assign-card').hidden = !isAdmin;
  const data = await opSend('operator.list', {});
  if (!data) return;
  const tbody = document.getElementById('operators-body');
  tbody.textContent = '';
  for (const operator of data.operators) {
    const tr = document.createElement('tr');
    const name = document.createElement('td');
    name.className = 'mono';
    name.textContent = operator.username;
    tr.appendChild(name);
    const role = document.createElement('td');
    role.textContent = operator.role;
    tr.appendChild(role);
    const passkey = document.createElement('td');
    passkey.textContent = operator.registered ? 'registered' : 'invited (no passkey yet)';
    tr.appendChild(passkey);
    const action = document.createElement('td');
    if (isAdmin) {
      const select = document.createElement('select');
      select.setAttribute('aria-label', 'Role for ' + operator.username);
      for (const option of document.getElementById('op-role').options) {
        const item = document.createElement('option');
        item.value = option.value;
        item.textContent = option.textContent;
        if (option.value === operator.role) item.selected = true;
        select.appendChild(item);
      }
      action.appendChild(select);
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Set role';
      button.addEventListener('click', function () { setRole(operator.username, select.value); });
      action.appendChild(button);
    } else {
      action.textContent = '—';
    }
    tr.appendChild(action);
    tbody.appendChild(tr);
  }
}
loadOperators();
"#;

fn layout(title: &str, content: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " — E-Government" }
                script src="https://unpkg.com/htmx.org@2.0.4" {}
                style { (PreEscaped(CSS)) }
            }
            body {
                header {
                    nav {
                        span.brand { "E-Government" }
                        a href="/" { "Overview" }
                        a href="/identities" { "Identities" }
                        a href="/applications" { "Applications" }
                        a href="/payments" { "Payments" }
                        a href="/wallet" { "Wallet" }
                        a href="/events" { "Event log" }
                        a href="/certificates" { "Certificates" }
                        a href="/operators" { "Operators" }
                        a href="/auth" { "Auth" }
                    }
                }
                main { (content) }
            }
        }
    }
}

pub fn home(identities: usize, events: usize, chain_ok: bool) -> Markup {
    layout(
        "Overview",
        html! {
            h1 { "Open Sovereign E-Government Platform" }
            p.lead { "Every interaction is a request/response; every state change is a signed, append-only event." }
            div.cards {
                div.card {
                    div.label { "Identities" }
                    div.value { (identities) }
                }
                div.card {
                    div.label { "Events" }
                    div.value { (events) }
                }
                div.card {
                    div.label { "Event chain" }
                    @if chain_ok {
                        div.value.ok { "Verified" }
                    } @else {
                        div.value.bad { "Broken" }
                    }
                }
            }
            h2 { "Request API" }
            p { "Submit a request envelope to " code { "POST /api/requests" } " and receive its correlated response:" }
            pre {
                (r#"{
  "id": "0b6f5e2c-3f5a-4c9e-9a9e-2f6b1d8c7a11",
  "actor": "did:egov:4f1c...",
  "action": "identity.register",
  "payload": { "registry_key": "LU-1990-0001", "display_name": "Ada Lovelace" },
  "issued_at": "2026-12-19T18:00:00Z"
}"#)
            }
            p {
                "Actions: " code { "identity.register" } ", " code { "identity.get" } ", "
                code { "identity.list" } ", " code { "identity.link" } ", "
                code { "event.list" } ", " code { "event.verify" } ", " code { "event.get" } ", "
                code { "certificate.issue" } ", " code { "certificate.list" } ", "
                code { "certificate.verify" } ", " code { "certificate.status_list" } ", "
                code { "certificate.revoke" } ", " code { "application.submit" } ", "
                code { "application.transition" } ", " code { "application.get" } ", "
                code { "application.list" } ", " code { "payment.initiate" } ", "
                code { "payment.settle" } ", " code { "payment.refund" } ", "
                code { "payment.get" } ", " code { "payment.list" } ", "
                code { "totp.enroll" } ", " code { "totp.verify" } ", "
                code { "notification.send" } ", " code { "key.rotate" } "."
            }
        },
    )
}

pub fn identities(identities: &[Identity]) -> Markup {
    layout(
        "Identities",
        html! {
            h1 { "Civil registry" }
            p.lead { "Identities are derived from a registry key; the key itself is never stored." }
            form.inline method="post" action="/identities" {
                label { "Registry key" input type="text" name="registry_key" required placeholder="LU-1990-0001"; }
                label { "Display name" input type="text" name="display_name" required placeholder="Ada Lovelace"; }
                button type="submit" { "Register identity" }
            }
            @if identities.is_empty() {
                p.empty { "No identities registered yet." }
            } @else {
                table {
                    thead { tr { th { "Identifier" } th { "Display name" } th { "Registered" } } }
                    tbody {
                        @for identity in identities {
                            tr {
                                td.mono { (identity.id) }
                                td { (identity.display_name) }
                                td { (identity.created_at.format("%Y-%m-%d %H:%M UTC")) }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn applications(applications: &[Application]) -> Markup {
    layout(
        "Applications",
        html! {
            h1 { "Administrative applications" }
            p.lead { "Workflow state is projected from the signed event log (submitted → in review → approved / rejected)." }
            div.card {
                h2 { "Submit application" }
                label { "Registry key" input type="text" id="app-registry-key" placeholder="LU-1990-0001"; }
                label { "Service" input type="text" id="app-service" placeholder="residence"; }
                button type="button" onclick="submitApplication()" { "Submit application" }
            }
            p id="app-status" aria-live="polite" {}
            @if applications.is_empty() {
                p.empty { "No applications submitted yet." }
            } @else {
                table {
                    thead {
                        tr { th { "Service" } th { "Subject" } th { "Status" } th { "Submitted" } th { "Application id" } th { "Action" } th { "Fee" } }
                    }
                    tbody {
                        @for application in applications {
                            tr {
                                td { (application.service) }
                                td.mono { (application.subject) }
                                td { (application.status.as_str()) }
                                td { (application.submitted_at.format("%Y-%m-%d %H:%M UTC")) }
                                td.mono { (application.id) }
                                td {
                                    @if application.status.as_str() == "submitted" {
                                        button type="button" onclick=(format!("transitionApplication('{}', 'in_review')", application.id)) { "Start review" }
                                    } @else if application.status.as_str() == "in_review" {
                                        button type="button" onclick=(format!("transitionApplication('{}', 'approved')", application.id)) { "Approve" }
                                        " "
                                        button type="button" onclick=(format!("transitionApplication('{}', 'rejected')", application.id)) { "Reject" }
                                    } @else {
                                        "—"
                                    }
                                }
                                td {
                                    button type="button" onclick=(format!("payFee('{}', '{}')", application.id, application.subject)) { "Pay fee" }
                                }
                            }
                        }
                    }
                }
            }
            noscript { p { "JavaScript is required to submit and act on applications." } }
            script { (PreEscaped(APPLICATIONS_JS)) }
        },
    )
}

pub fn payments(payments: &[Payment], balances: &[(IdentityId, i64)]) -> Markup {
    layout(
        "Payments",
        html! {
            h1 { "Payments" }
            p.lead { "Payment state is projected from the signed event log." }
            @if !balances.is_empty() {
                h2 { "Balances" }
                table {
                    thead { tr { th { "Party" } th { "Balance (EUR)" } } }
                    tbody {
                        @for (party, amount) in balances {
                            tr {
                                td.mono { (party) }
                                td { (amount) }
                            }
                        }
                    }
                }
            }
            @if payments.is_empty() {
                p.empty { "No payments yet." }
            } @else {
                table {
                    thead {
                        tr { th { "Payer" } th { "Amount" } th { "Status" } th { "Reference" } th { "Provider" } th { "Payment id" } }
                    }
                    tbody {
                        @for payment in payments {
                            tr {
                                td.mono { (payment.payer) }
                                td { (payment.amount) " " (payment.currency) }
                                td { (payment.status.as_str()) }
                                td.mono { (payment.reference.as_deref().unwrap_or("—")) }
                                td.mono { (payment.provider_ref.as_deref().unwrap_or("—")) }
                                td.mono { (payment.id) }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn wallet(subject: Option<&IdentityId>, credentials: &[SignedCredential]) -> Markup {
    layout(
        "Wallet",
        html! {
            h1 { "Document wallet" }
            p.lead { "A citizen's issued Verifiable Credentials, viewed by subject." }
            form.inline method="get" action="/wallet" {
                label { "Subject DID" input type="text" name="subject" placeholder="did:egov:..."; }
                button type="submit" { "Show wallet" }
            }
            @if let Some(subject) = subject {
                h2 { "Credentials for " code { (subject) } }
                @if credentials.is_empty() {
                    p.empty { "No credentials for this subject." }
                } @else {
                    table {
                        thead {
                            tr { th { "Type" } th { "Issued" } th { "Credential id" } }
                        }
                        tbody {
                            @for credential in credentials {
                                tr {
                                    td { (credential.credential.types.get(1).cloned().unwrap_or_default()) }
                                    td { (credential.credential.issuance_date.format("%Y-%m-%d %H:%M UTC")) }
                                    td.mono { (credential.credential.id) }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn events_page(events: &[SignedEvent], chain_ok: bool) -> Markup {
    layout(
        "Event log",
        html! {
            h1 { "Signed event log" }
            p.lead { "Append-only, hash-chained, Ed25519-signed. Refreshes automatically." }
            div
                id="events-table"
                hx-get="/events/table"
                hx-trigger="every 5s"
                hx-swap="innerHTML"
            {
                (events_table_inner(events, chain_ok))
            }
        },
    )
}

pub fn events_table(events: &[SignedEvent], chain_ok: bool) -> Markup {
    events_table_inner(events, chain_ok)
}

fn events_table_inner(events: &[SignedEvent], chain_ok: bool) -> Markup {
    html! {
        p {
            "Chain status: "
            @if chain_ok {
                strong.ok { "verified" }
            } @else {
                strong.bad { "BROKEN" }
            }
        }
        @if events.is_empty() {
            p.empty { "No events recorded yet." }
        } @else {
            table {
                thead {
                    tr { th { "#" } th { "Kind" } th { "Actor" } th { "Recorded" } th { "Hash" } }
                }
                tbody {
                    @for event in events.iter().rev() {
                        tr {
                            td { (event.body.seq) }
                            td { (event.body.kind) }
                            td.mono { (event.body.actor) }
                            td { (event.body.recorded_at.format("%Y-%m-%d %H:%M:%S UTC")) }
                            td.mono { (event.hash.get(..12).unwrap_or(&event.hash)) "…" }
                        }
                    }
                }
            }
        }
    }
}

pub fn certificates(credentials: &[SignedCredential], revoked: &HashSet<String>) -> Markup {
    layout(
        "Certificates",
        html! {
            h1 { "Issued certificates (Verifiable Credentials)" }
            p.lead { "Signed with the platform Ed25519 key; each credential is individually verifiable." }
            @if credentials.is_empty() {
                p.empty { "No certificates issued yet." }
            } @else {
                table {
                    thead {
                        tr { th { "Type" } th { "Subject" } th { "Issued" } th { "Status" } th { "Credential id" } th { "Proof" } }
                    }
                    tbody {
                        @for credential in credentials {
                            tr {
                                td { (credential.credential.types.get(1).cloned().unwrap_or_default()) }
                                td.mono { (credential.credential.subject) }
                                td { (credential.credential.issuance_date.format("%Y-%m-%d %H:%M UTC")) }
                                td {
                                    @if revoked.contains(&credential.credential.id) {
                                        strong.bad { "revoked" }
                                    } @else {
                                        strong.ok { "active" }
                                    }
                                }
                                td.mono { (credential.credential.id) }
                                td.mono { (credential.proof.proof_type) }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn auth_page() -> Markup {
    layout(
        "Authentication",
        html! {
            h1 { "Passkey authentication (FIDO2 / WebAuthn)" }
            p.lead { "Register a passkey for an operator and sign in with it. Open this site via http://localhost:3000 for WebAuthn to work." }
            div.cards {
                div.card {
                    h2 { "Register passkey" }
                    label { "Username" input type="text" id="reg-username" placeholder="operator1"; }
                    label { "Display name" input type="text" id="reg-display" placeholder="Operator One"; }
                    button type="button" onclick="registerPasskey()" { "Register passkey" }
                }
                div.card {
                    h2 { "Sign in" }
                    label { "Username" input type="text" id="login-username" placeholder="operator1"; }
                    button type="button" onclick="loginPasskey()" { "Sign in with passkey" }
                }
            }
            p id="auth-status" aria-live="polite" {}
            pre id="auth-result" {}
            noscript { p { "JavaScript is required for passkey authentication." } }
            script { (PreEscaped(AUTH_JS)) }
        },
    )
}

pub fn operators(roles: &[Role]) -> Markup {
    layout(
        "Operators",
        html! {
            h1 { "Operators and roles" }
            p.lead { "Every operator signs in with a passkey at /auth; an admin assigns the role each one holds. Actions outside a role return forbidden." }
            div.card id="op-assign-card" hidden {
                h2 { "Assign a role" }
                p { "Pre-provision a username that has not registered a passkey yet — the role applies as soon as they register at /auth." }
                label { "Username" input type="text" id="op-username" placeholder="registrar1"; }
                label { "Role"
                    select id="op-role" {
                        @for role in roles {
                            option value=(role.as_str()) { (role.as_str()) }
                        }
                    }
                }
                button type="button" onclick="assignRole()" { "Assign role" }
            }
            p id="op-status" aria-live="polite" {}
            table {
                thead { tr { th { "Operator" } th { "Role" } th { "Passkey" } th { "Action" } } }
                tbody id="operators-body" {}
            }
            noscript { p { "JavaScript is required to view and manage operators." } }
            script { (PreEscaped(OPERATORS_JS)) }
        },
    )
}

const AI_ASSISTANT_JS: &str = r#"
async function askAi() {
  const msg = document.getElementById('ai-msg').value;
  const out = document.getElementById('ai-out');
  out.textContent = '…';
  try {
    const res = await fetch('/api/ai/assistant', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: msg }),
    });
    const data = await res.json();
    out.textContent = JSON.stringify(data, null, 2);
  } catch (e) {
    out.textContent = 'Error: ' + e;
  }
}
"#;

pub fn ai_assistant_page() -> Markup {
    layout(
        "AI Assistant",
        html! {
            h1 { "AI Assistant (local)" }
            p.lead { "A small, local, read-only assistant. It can retrieve and verify information, never change it." }
            div.card {
                label { "Your question"
                    textarea id="ai-msg" rows="3" placeholder="مثال: ما حالة طلبي؟ / What is my application status?" {}
                }
                button type="button" onclick="askAi()" { "Ask" }
                pre id="ai-out" style="white-space:pre-wrap;background:#f6f7f9;padding:1rem;border-radius:6px;min-height:3rem;" { "" }
            }
            noscript { p { "JavaScript is required to use the assistant." } }
            script { (PreEscaped(AI_ASSISTANT_JS)) }
        },
    )
}

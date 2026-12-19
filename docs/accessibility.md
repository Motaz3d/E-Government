# Accessibility Gap Analysis (WCAG 2.2 / EN 301 549)

Current status of the web UI (Maud SSR + HTMX + inline JS). This is an
initial gap analysis, not a formal audit.

## Level targeted: WCAG 2.2 AA

| Success criterion | Status | Gap / note |
|---|---|---|
| 1.1.1 Non-text content | Partial | No meaningful images used; status text is plain text (good) |
| 1.3.1 Info & relationships | Partial | Tables use `<th>`; but some labels are visual-only |
| 1.4.1 Use of colour | Fail (risk) | status shown via colour (`active`/`revoked`) — need text too (already text: "active"/"revoked") |
| 1.4.3 Contrast (AA) | Unverified | colours not yet contrast-tested |
| 2.1.1 Keyboard | Partial | buttons are keyboard-operable; no custom widgets |
| 2.4.2 Page titled | Pass | each page has a `<title>` |
| 2.4.7 Focus visible | Fail | no visible focus indicator style |
| 3.3.2 Labels | Partial | inputs have `<label>` in forms, but JS-only inputs may lack `for`/`id` |
| 4.1.2 Name, Role, Value | Partial | native elements mostly; dynamic status updates not announced via ARIA live region |

## JS-only interactions

- `/applications` and `/auth` rely on inline JS for submission; without a clear
  fallback message they degrade silently. Add a `<noscript>` notice and ensure
  status messages use `aria-live`.

## Recommended fixes (prioritised)

1. Add visible `:focus` styling and `aria-live="polite"` on status areas.
2. Associate every input with a programmatic `<label for>`.
3. Run automated + manual contrast checks (target 4.5:1 normal text).
4. Test with a screen reader and keyboard-only navigation.
5. Add `<noscript>` fallback and graceful degradation.

## Status

**Not yet conformant to WCAG 2.2 AA.** To be addressed before a production/pilot
release, and formally re-audited.

# PromptShield Dashboard

A security console for tenant admins and analysts: live guard traffic plus the guard policy editor. Vanilla JavaScript ES modules, **no build step and no npm dependencies**, so there is no third-party JavaScript supply chain to vet.

## Run it locally

```bash
# terminal 1: API (see the main README for first-time setup)
cd backend && uv run uvicorn app.main:app --reload

# terminal 2: dashboard on the origin the API allows by default
cd frontend && python -m http.server 5173
```

Open http://localhost:5173 and sign in.

> Use `localhost`, not `127.0.0.1`. The API's CORS allowlist and the refresh cookie are tied to `http://localhost:5173`.

## What each role sees

| Role | Traffic (`#traffic`) | Guard policy (`#policy`) |
|---|---|---|
| `admin` | Full view | Full editor: change settings, review a before/after diff, save |
| `analyst` (`audit:read`, `policy:read`) | Full view | Same view, every control disabled, with a read-only banner |
| `client` | A "no access" state; the API would return 403 anyway | Same |

Admins and analysts land on Traffic. Nav links only appear for views the role can open.

The UI hides what a role can't do, but the **API is the real enforcement point**: every request is checked server-side by RBAC.

## Traffic view

Answers "what did the guards just do?" for your tenant.

- **KPIs** for the last 24 hours or 7 days: requests, blocked (and %), flagged (and how many *would* have been blocked in log-only mode), requests with PII redacted, sanitized responses, and guard latency p95/p50.
- **Requests over time**: stacked blocked / flagged / allowed bars (1-hour buckets for 24h, 6-hour for 7d).
- **Risk score distribution** with the tenant's current flag and block thresholds drawn on it, so you can see how close benign traffic sits to the line before you tune it.
- **Why requests were blocked** (injection, PII, system-prompt leak), **attack techniques**, and **PII types found**.
- **Latest requests** feed: status filter, cursor-based "Load more", and a detail dialog with rule IDs, entity counts, sanitizer actions and the prompt/output SHA-256.
- **Live**: refreshes every 15 seconds while the tab is visible (pause with the Live button). New rows slide in at the top.

Charts are hand-drawn SVG (no chart library). Each one is keyboard-readable (focus it, then use the arrow keys) and has a screen-reader table with the same numbers.

**Prompt-free by design (T-38, C-50).** The API builds all of this from audit events, which only hold scores, rule IDs, entity counts and hashes. There is no prompt or reply text to show, so a stolen analyst login can't read conversations. To check whether a specific prompt caused a row, hash it with SHA-256 and compare.

### Demo data

A fresh database has no traffic. This sends a realistic mix (benign questions, injection attacks, prompts with PII, and requests that make the mock model misbehave) through the **real** `/v1/chat` guard pipeline, then spreads the events over the past week:

```bash
cd backend
PS_SEED_PASSWORD='your-admin-password' uv run python -m app.scripts.seed_traffic \
  --email you@example.com --count 300
```

It refuses to run when `PS_ENV=prod`.

## Policy editor safety features

- **Review before save.** Saving opens a before/after table. Changes that reduce protection are flagged with the reason: switching to `log_only`, raising a threshold, turning PII or sanitization off, removing an entity type, exposing findings, or adding an allowlisted domain. Weakening changes need an explicit "I understand" checkbox before the save button unlocks.
- **No silent overwrites.** The page remembers the policy `ETag` and sends it as `If-Match`. If another admin saved in the meantime, the API returns `412` and the dashboard offers to load the latest version instead of undoing their change.
- **Full replace.** `PUT /admin/policy` replaces the whole policy (missing fields reset to defaults), so the dashboard always sends every field.
- **Same rules on both sides.** `src/policy-model.js` mirrors the server's validation (threshold ranges, flag < block, bare domains only) for instant feedback. The server still re-validates, and `422` errors are mapped back onto the right field.

## Browser security (threat model T-23, T-33)

| Control | How |
|---|---|
| No HTML injection | Every element is built with `createElement` + `textContent` (`src/dom.js`). CI fails if HTML-parsing DOM sinks or string eval appear in `src/`. |
| Strict CSP | `default-src 'none'`; scripts, styles and fonts from `'self'` only; `connect-src` is the API origin only. No inline scripts or styles, no CDNs. Fonts (Geist, JetBrains Mono, OFL) are self-hosted in `fonts/`. |
| Token handling | Access token lives in a module variable, never `localStorage`. The refresh token is an HttpOnly, SameSite=Strict cookie scoped to `/auth`. Cookie calls send the `X-Requested-By` CSRF header. |
| No referrer leaks | `<meta name="referrer" content="no-referrer">` |

**Known gap:** a `<meta>` CSP can't set `frame-ancestors` (clickjacking protection). That needs an HTTP header from the host that serves these files, which arrives with deployment in Week 5.

## Pointing at another API

Change both of these in `index.html` (they must match, or the CSP blocks the call):

1. `<meta name="ps-api-base" content="https://api.example.com">`
2. `connect-src https://api.example.com` in the CSP

Then add the dashboard's origin to the API's `PS_ALLOWED_ORIGINS`.

## Tests

```bash
cd frontend && node --test tests/*.test.js
```

These cover the policy logic (validation, diffs, which changes count as weakening, domain rules, `422` error mapping) and the traffic helpers (chart scales, labels, number formatting, signal tags). The CI `frontend` job also runs the DOM-sink and CSP checks.

## Layout

```
frontend/
├── index.html            # CSP, API base, entry module
├── favicon.svg
├── fonts/                # self-hosted woff2 + OFL licenses
├── src/
│   ├── app.js            # session resume, app shell, hash routing, sign out
│   ├── api.js            # fetch wrapper, in-memory token, refresh + retry
│   ├── dom.js            # safe element builder and icons
│   ├── policy-model.js   # schema, validation, diff, weakening rules (no DOM)
│   ├── traffic-model.js  # labels, formatting, chart scales (no DOM)
│   ├── toast.js
│   ├── styles.css        # tokens, light + dark (prefers-color-scheme)
│   └── views/
│       ├── login.js
│       ├── policy.js
│       └── traffic.js    # KPIs, SVG charts, live feed, request detail
└── tests/
    ├── policy-model.test.js
    └── traffic-model.test.js
```

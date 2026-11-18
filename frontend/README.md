# PromptShield Dashboard

A guard-policy console for tenant admins and analysts. Vanilla JavaScript ES modules, **no build step and no npm dependencies**, so there is no third-party JavaScript supply chain to vet.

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

| Role | Guard policy view |
|---|---|
| `admin` (`policy:write`) | Full editor: change settings, review a before/after diff, save |
| `analyst` (`policy:read`) | Same view, every control disabled, with a read-only banner |
| `client` | A "no access" state; the API would return 403 anyway |

The UI hides what a role can't do, but the **API is the real enforcement point**: every request is checked server-side by RBAC.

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

These cover the policy logic: validation, diffs, which changes count as weakening, domain rules, and `422` error mapping. The CI `frontend` job also runs the DOM-sink and CSP checks.

## Layout

```
frontend/
├── index.html            # CSP, API base, entry module
├── favicon.svg
├── fonts/                # self-hosted woff2 + OFL licenses
├── src/
│   ├── app.js            # session resume, app shell, sign out
│   ├── api.js            # fetch wrapper, in-memory token, refresh + retry
│   ├── dom.js            # safe element builder and icons
│   ├── policy-model.js   # schema, validation, diff, weakening rules (no DOM)
│   ├── toast.js
│   ├── styles.css        # tokens, light + dark (prefers-color-scheme)
│   └── views/
│       ├── login.js
│       └── policy.js
└── tests/
    └── policy-model.test.js
```

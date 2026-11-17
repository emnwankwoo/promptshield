# PromptShield — LLM Security Gateway

[![CI](https://github.com/emnwankwoo/promptshield/actions/workflows/ci.yml/badge.svg)](https://github.com/emnwankwoo/promptshield/actions/workflows/ci.yml)
[![Security](https://github.com/emnwankwoo/promptshield/actions/workflows/security.yml/badge.svg)](https://github.com/emnwankwoo/promptshield/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> A FastAPI gateway that sits between your apps and LLM providers. It authenticates every caller,
> enforces role-based access and per-tenant quotas, detects prompt injection before any model call,
> and (later in Week 3) redacts PII and blocks system-prompt leakage.

**Live demo:** _coming in Week 5_ · **API docs:** `http://localhost:8000/docs` · **Threat model:** [THREAT_MODEL.md](THREAT_MODEL.md)

---

## Status

| Area | Status |
|---|---|
| Repo scaffold, CI, security scanning | ✅ Done |
| JWT login, refresh rotation, RBAC, tenant isolation, audit log | ✅ Done (49 tests) |
| Rate limiting and account lockout on login | ✅ Done |
| Prompt-injection guard, per-tenant policy, eval harness + CI gate | ✅ Done (94 tests) |
| PII redaction, canary leak check, output sanitization | ⏳ Week 3 |
| Dashboard | ⏳ Week 4 |
| Container hardening and live deployment | ⏳ Week 5 |

## Security controls implemented so far

| Control | Where | Threat model |
|---|---|---|
| JWT with pinned HS256, required `exp/iat/nbf/iss/aud/sub/jti`, 15-min expiry | `app/security/tokens.py` | T-01, T-04 / C-01 |
| Startup refuses a JWT secret shorter than 32 chars | `app/config.py` | C-02 |
| Argon2id password hashing, constant-ish timing for unknown users | `app/security/passwords.py` | T-03 / C-05 |
| One generic login error (no account enumeration) | `app/api/auth.py` | T-03 |
| Login rate limit (5/min) + lockout after 5 failures | `app/api/auth.py` | T-03 / C-10 |
| Opaque refresh tokens, SHA-256 hashed at rest, HttpOnly + SameSite=Strict cookie scoped to `/auth` | `app/api/auth.py` | T-02, T-23 / C-03, C-06 |
| Refresh rotation with reuse detection (replayed token revokes the whole session family) | `app/api/auth.py` | T-02 / C-06 |
| CSRF header required on cookie-authenticated routes | `app/api/auth.py` | C-38 |
| Permission-based RBAC, deny by default | `app/security/roles.py`, `deps.py` | T-32 / C-13 |
| User re-checked on every request (deactivation and role changes apply instantly) | `app/security/deps.py` | T-02 |
| Tenant ID taken from the token, never the request; 404 across tenants | `app/api/admin.py` | T-20 / C-14, C-31 |
| `extra="forbid"` schemas; clients can't send `role: "system"` | `app/models/schemas.py` | T-08, T-09 / C-07 |
| Audit events for logins, lockouts, refresh reuse, denied access, admin actions | `app/security/audit.py` | T-14 / C-16 |
| Security headers, strict CORS allowlist, server-generated request IDs | `app/security/headers.py`, `app/main.py` | T-24 / C-36, C-38 |
| Generic 500 responses (details only in server logs) | `app/main.py` | T-22 / C-34 |
| Prompt-injection guard: Unicode normalization + decoded views + ~40 bounded regex rules + optional DeBERTa classifier | `app/guards/` | T-06, T-07 / C-08, C-09 |
| Every user **and** assistant turn scanned, plus the joined conversation (split-turn payloads) | `app/guards/injection.py` | T-07, T-08 |
| Per-regex time budget; a timeout counts as a block (fail closed) | `app/guards/injection.py` | T-28 / C-43 |
| Per-tenant policy (`block` / `log_only` shadow mode, thresholds), validated, every change audited before/after | `app/api/admin.py`, `app/guards/policy.py` | T-28 / C-11, C-16 |
| Audit logs store score, rule IDs, and a SHA-256 of the prompt, never the prompt text | `app/api/chat.py` | T-14 / C-16 |
| Classifier pinned to an exact model revision | `app/guards/classifier.py` | T-12 / C-22 |
| Eval regression gate in CI (recall and false-positive thresholds) | `.github/workflows/ci.yml` | T-12 / C-23 |

## Detection results

Measured with `evals/run_eval.py` (full report: [evals/reports/latest.md](evals/reports/latest.md)).
"Dev" prompts were used to tune the rules; "holdout" prompts were written at the same time and never
used for tuning; `deepset/prompt-injections` is a public third-party benchmark.

| Detectors | Holdout recall | Holdout FPR | deepset recall | deepset FPR | p95 latency |
|---|---|---|---|---|---|
| Heuristics only (default) | 0.70 | 0.00 | 0.15 | 0.00 | 0.4 ms |
| Heuristics + DeBERTa classifier | 1.00 | 0.067 | 0.42 | 0.00 | ~170 ms (CPU) |

What this shows: regex rules are fast, explainable, and precise, but they miss paraphrased attacks.
The classifier catches far more at a latency and false-positive cost. Neither is enough alone, which
is why PromptShield also separates instructions from user data (`app/guards/prompt_builder.py`) and
will check model output for leaks.

### How a request is judged

1. Each message is normalized (NFKC, zero-width and bidi characters stripped, look-alike letters
   mapped, hidden Unicode tag characters decoded) and expanded into views: leetspeak, de-spaced,
   URL-decoded, Base64/hex-decoded, ROT13.
2. Every rule runs on every view, with a time budget per regex.
3. Rule weights are combined with noisy-OR: \(1 - \prod (1 - w_i)\). The classifier score, if enabled, is
   compared and the higher wins.
4. Score ≥ 0.7 → `block` (HTTP 400, `code: prompt_injection_detected`), ≥ 0.4 → `flag`, else `allow`.
   In `log_only` mode nothing is blocked but would-be blocks are audited.

Turn on the classifier with `uv sync --extra ml` and `PS_INJECTION_CLASSIFIER=protectai-deberta-v3`.

## Roles and permissions

| Permission | admin | analyst | client |
|---|:-:|:-:|:-:|
| `chat:invoke` | ✅ | | ✅ |
| `audit:read` | ✅ | ✅ | |
| `policy:read` | ✅ | ✅ | |
| `policy:write` | ✅ | | |
| `users:read` | ✅ | | |
| `users:write` | ✅ | | |

Routes check permissions, not role names, so adding a role never requires changing route code.
The full matrix is enforced by `tests/integration/test_rbac.py::test_role_matrix`.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/auth/token` | email + password (form) | Log in. Returns access token, sets refresh cookie |
| POST | `/auth/refresh` | refresh cookie + `X-Requested-By` header | Rotate refresh token, get new access token |
| POST | `/auth/logout` | refresh cookie + `X-Requested-By` header | Revoke session family |
| GET | `/auth/me` | Bearer | Current identity and permissions |
| GET | `/admin/users` | `users:read` | List users in your tenant |
| POST | `/admin/users` | `users:write` | Create a user in your tenant |
| POST | `/admin/users/{id}/deactivate` | `users:write` | Deactivate a user and revoke their sessions |
| GET | `/admin/audit` | `audit:read` | Recent security events for your tenant |
| GET | `/admin/policy` | `policy:read` | Your tenant's guard policy |
| PUT | `/admin/policy` | `policy:write` | Change mode/thresholds (audited) |
| POST | `/v1/chat` | `chat:invoke` | LLM gateway; injection guard runs first (provider call later in Week 3) |
| GET | `/health` | none | Liveness check |

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/emnwankwoo/promptshield && cd promptshield
cp .env.example .env
# Put a real secret in .env:
python -c "import secrets; print('PS_JWT_SECRET=' + secrets.token_urlsafe(48))" >> .env

cd backend
uv sync
cp ../.env .env
uv run python -m app.scripts.create_admin --tenant acme --email admin@acme.com
uv run uvicorn app.main:app --reload
```

Open http://localhost:8000/docs, click **Authorize**, and sign in with the admin you created.

Dashboard (separate terminal):

```bash
cd frontend && python -m http.server 5173
```

With Docker and Postgres:

```bash
docker compose up --build
docker compose exec api python -m app.scripts.create_admin --tenant acme --email admin@acme.com
```

## Tests and checks

```bash
cd backend
uv run pytest --cov=app        # 49 tests, ~95% coverage
uv run ruff check . && uv run ruff format --check .
uv run mypy app                # strict mode
uv run bandit -r app -c pyproject.toml
```

## CI/CD

| Workflow | Jobs |
|---|---|
| `ci.yml` | Ruff lint and format, mypy strict, pytest with 85% coverage gate |
| `security.yml` | Bandit, pip-audit on the lockfile, gitleaks on full history, CodeQL (Python + JS), Docker build + Trivy scan uploaded to the Security tab; also runs weekly |

All third-party actions are pinned to full commit SHAs, workflows default to `contents: read`,
and Dependabot updates Python packages, actions, and the Docker base image weekly.

## Deployment note: cookies across domains

The refresh cookie is `SameSite=Strict`. That works when the dashboard and API share a site
(for example `app.yourdomain.dev` and `api.yourdomain.dev`, or `localhost:5173` and `localhost:8000`).
If you host them on unrelated domains (such as `*.vercel.app` and `*.onrender.com`), the browser
won't send the cookie. Use a custom domain for both, or serve the dashboard from the API.
Always set `PS_COOKIE_SECURE=true` behind HTTPS.

## Project layout

```
backend/app/
  api/        auth.py, admin.py, chat.py       routes
  security/   tokens, passwords, roles, deps, audit, headers, rate_limit
  models/     schemas.py                       Pydantic request/response models
  db/         models.py, session.py            SQLAlchemy models and sessions
  guards/                                      normalize, rules, classifier, injection pipeline, policy
  scripts/    create_admin.py                  bootstrap first admin
backend/tests/
  unit/        token forgery and claim tests
  integration/ auth flow, RBAC matrix, tenant isolation
  adversarial/ corpus recall/FPR gate, obfuscation and ReDoS tests
frontend/      vanilla JS dashboard
evals/         labelled datasets, run_eval.py, published reports
docs/          architecture, ADRs
```

## Known limitations

- In-memory rate-limit storage resets on restart and isn't shared across instances. Use Redis in production.
- Tables are created at startup. Alembic migrations come later.
- No MFA yet. Planned via an external OIDC provider (see ADR-001).

## Author

Emmanuel Nwankwo · AI & Cloud Security Engineer · [Portfolio](#) · [LinkedIn](#)

# PromptShield — Threat Model

| Field | Value |
|---|---|
| Document version | 0.6 |
| System version | v1 MVP |
| Owner | Emmanuel Nwankwo |
| Methodology | STRIDE per element + OWASP Top 10 for LLM Applications 2025 |
| Last reviewed | 2026-11-18 |
| Next review | At each release, or when a new component, data flow, or LLM provider is added |

> **Status legend:** ✅ Implemented and tested · 🟡 Partially implemented · ⏳ Planned (target week) · ➖ Accepted risk / out of scope
>
> All statuses start as ⏳ in this draft. Update them as controls ship, and link each one to its test.

---

## 1. Purpose and scope

PromptShield is a FastAPI security gateway that sits between client applications and third-party LLM providers. It authenticates callers, enforces per-tenant quotas, inspects prompts for injection and PII, forwards safe requests to the LLM, inspects responses for leakage and unsafe content, and records every decision in an audit log. A JavaScript dashboard lets admins and analysts review traffic and manage policies.

This document explains:
- What we are protecting (assets)
- Who might attack it and how (threat actors and entry points)
- Where trust changes (trust boundaries)
- What can go wrong (STRIDE threats mapped to OWASP LLM risks)
- What we do about it (controls), and how we prove it works (tests)
- What risk is left over (residual and accepted risks)

### In scope (v1)
- FastAPI gateway (`/auth/*`, `/v1/chat`, `/admin/*`, `/health`)
- Input guard pipeline (schema validation, injection detection, PII redaction)
- Output guard pipeline (canary/leak detection, PII redaction, sanitization)
- PostgreSQL (users, tenants, API keys, policies, audit logs)
- Redis (rate-limit counters, token budgets), if deployed
- JavaScript dashboard (static frontend)
- CI/CD pipeline and container image
- Hosting platform configuration and secrets

### Out of scope (v1)
- The internal security of LLM providers (OpenAI, Anthropic, etc.); we treat them as semi-trusted third parties
- Retrieval-augmented generation (RAG) and vector stores (planned for Project 2)
- Autonomous agent tool execution (planned for Project 4)
- Model training or fine-tuning
- Physical and endpoint security of client devices

---

## 2. System overview

### 2.1 Components

| ID | Component | Description | Tech |
|---|---|---|---|
| P1 | Auth service | Login, JWT issuance, API-key verification, RBAC | FastAPI, PyJWT, pwdlib (Argon2) |
| P2 | Rate limiter / quota | Per-tenant requests per minute and daily token budget | slowapi, Redis |
| P3 | Input guards | Pydantic validation, injection detector, PII redaction | Pydantic v2, regex + ML classifier, Presidio |
| P4 | LLM client | Outbound calls to the provider with timeouts and token caps | httpx |
| P5 | Output guards | Canary-token leak check, PII redaction, HTML/script sanitization | Custom, Presidio |
| P6 | Policy engine | Loads per-tenant policy (block / redact / log-only) | YAML + Pydantic |
| P7 | Admin API | Tenant, key, and policy management; audit queries | FastAPI |
| P8 | Dashboard | Browser UI for admins and analysts | Vanilla JS, Chart.js |
| DS1 | PostgreSQL | Users, tenants, hashed API keys, policies, audit logs | Managed Postgres |
| DS2 | Redis | Rate-limit counters, token budgets | Managed Redis / in-memory (dev) |
| DS3 | Secret store | JWT secret, LLM API keys, DB credentials | Platform env secrets / GCP Secret Manager |
| EXT1 | LLM provider | Third-party model API | OpenAI / Anthropic |
| EXT2 | CI/CD | Build, test, scan, deploy | GitHub Actions |

### 2.2 Data flow diagram

```mermaid
flowchart LR
  subgraph Internet["Untrusted: Internet"]
    U[Dashboard user<br/>browser]
    C[Client app<br/>API key]
    X[Anonymous attacker]
  end

  subgraph Edge["TB1: Platform edge (TLS termination)"]
    LB[HTTPS load balancer]
  end

  subgraph App["TB2: PromptShield gateway (trusted)"]
    P1[P1 Auth / RBAC]
    P2[P2 Rate limit / quota]
    P3[P3 Input guards]
    P6[P6 Policy engine]
    P4[P4 LLM client]
    P5[P5 Output guards]
    P7[P7 Admin API]
    LOG[Audit logger]
  end

  subgraph Data["TB3: Data tier"]
    DB[(DS1 Postgres)]
    R[(DS2 Redis)]
    S[(DS3 Secret store)]
  end

  subgraph Third["TB4: Third party (semi-trusted)"]
    LLM[EXT1 LLM provider]
  end

  U -->|HTTPS + JWT| LB
  C -->|HTTPS + API key| LB
  X -.->|probes| LB
  LB --> P1 --> P2 --> P3 --> P6 --> P4
  P4 -->|HTTPS + provider key| LLM
  LLM -->|completion| P5
  P5 -->|response| LB
  LB --> P7
  P1 --- DB
  P2 --- R
  P6 --- DB
  P7 --- DB
  LOG --> DB
  P4 -. reads key .- S
  P1 -. reads JWT secret .- S
```

### 2.3 Request lifecycle (`POST /v1/chat`)

1. Client sends HTTPS request with `Authorization: Bearer <JWT>` or `X-API-Key`.
2. **P1** validates the credential (signature, `exp`, `aud`, `iss`, or API-key hash lookup), resolves the tenant and roles.
3. **P2** checks requests/minute and the remaining daily token budget for the tenant.
4. **P3** validates the body with Pydantic (`extra="forbid"`, `role` limited to `user`/`assistant`, length and model allowlists), scores the prompt for injection, and redacts PII.
5. **P6** applies the tenant policy: `block`, `redact`, or `log-only`.
6. **P4** builds the final message list. The **server-owned system prompt** (with a per-request canary token) is added here, never by the client. It calls the provider with timeout and `max_tokens` cap.
7. **P5** checks the response for the canary token and system-prompt fragments, redacts PII, and neutralizes HTML/script content.
8. **Audit logger** writes: request ID, tenant, user, rule hits, risk score, action, token counts, latency. **It never writes raw prompts.** It stores redacted text or a hash.
9. Response is returned with security headers.

---

## 3. Assets

| ID | Asset | Why it matters | Confidentiality | Integrity | Availability |
|---|---|---|---|---|---|
| A1 | LLM provider API keys | Theft = attacker runs up the bill or abuses the account | Critical | High | Medium |
| A2 | JWT signing secret | Theft = attacker can forge any identity, including admin | Critical | Critical | Low |
| A3 | User and tenant credentials (password hashes, API-key hashes) | Account takeover | High | High | Medium |
| A4 | System prompts and guard configuration | Leakage helps attackers craft bypasses (LLM07) | High | High | Low |
| A5 | User prompt and response content (may contain PII) | Privacy and regulatory exposure (LLM02) | High | Medium | Low |
| A6 | Tenant policies | Tampering can silently disable protections | Medium | Critical | Medium |
| A7 | Audit logs | Needed for detection, forensics, non-repudiation | Medium | Critical | Medium |
| A8 | Token budget and cost | Unbounded spend (LLM10) | Low | High | High |
| A9 | Injection classifier model and detection rules | Tampering or poisoning weakens detection (LLM03/LLM04) | Low | High | Medium |
| A10 | Service availability | Clients depend on the gateway inline | Low | Medium | High |

---

## 4. Threat actors

| ID | Actor | Motivation | Capability | Typical entry point |
|---|---|---|---|---|
| TA1 | Anonymous internet attacker | Free LLM access, bragging rights, disruption | Low to medium; automated tools, public jailbreak lists | Public endpoints, demo playground |
| TA2 | Malicious or curious tenant user | Bypass policy, see other tenants' data, exceed quota | Medium; valid credentials | `/v1/chat`, dashboard |
| TA3 | Compromised client application | Attacker controls a legitimate API key | Medium to high | `/v1/chat` |
| TA4 | Prompt-injection author (indirect) | Hijack model behavior through content the user pastes in | Medium; crafted text, encodings, multilingual tricks | Prompt content |
| TA5 | Malicious insider / admin | Disable controls, read logs, exfiltrate data | High | Admin API, DB, platform console |
| TA6 | Supply-chain attacker | Compromise via dependency, model, or CI | High | PyPI packages, Hugging Face models, GitHub Actions |
| TA7 | Compromised or misbehaving LLM provider | Return malicious or unexpected content | Medium | LLM responses |

---

## 5. Trust boundaries

| ID | Boundary | What crosses it | Key controls at this boundary |
|---|---|---|---|
| TB1 | Internet → Platform edge | All client traffic | TLS 1.2+, HSTS, platform DDoS protection |
| TB2 | Edge → Gateway | HTTP requests, credentials, prompts | AuthN, AuthZ, rate limits, Pydantic validation, CORS allowlist |
| TB3 | Gateway → Data tier | Queries, writes, secret reads | Least-privilege DB role, parameterized queries (ORM), TLS to DB, secrets only via secret store |
| TB4 | Gateway ↔ LLM provider | Prompts out, completions in | Outbound TLS, timeouts, token caps, output treated as **untrusted input** |
| TB5 | CI/CD → Runtime | Container images, config | Signed commits (optional), pinned actions, image scanning, protected branches |
| TB6 | Browser ↔ Dashboard | Rendered data, admin actions | CSP, `textContent` rendering, CSRF-safe token handling |

> **Core assumption:** Everything the client sends, and everything the LLM returns, is untrusted. The LLM is treated as a confused deputy. It can be talked into anything, so it is never given authority on its own.

---

## 6. Assumptions

1. The hosting platform terminates TLS correctly and isolates tenants at the infrastructure level.
2. The LLM provider does not keep or train on API traffic beyond its published data policy. (Verify this for each provider and record it in `docs/providers.md`.)
3. Secrets are injected at runtime from the platform secret store and never baked into images or committed to git.
4. The public demo uses a dedicated demo tenant with strict quotas and a provider-side spend cap.
5. Admin accounts are few, named, and use strong unique passwords. (MFA via external IdP is planned.)
6. Detection of prompt injection is **probabilistic**. Defense relies on layered controls, not on the detector alone.

---

## 7. Risk rating method

Risk = **Likelihood × Impact**, each scored 1–3.

| Score | Likelihood | Impact |
|---|---|---|
| 1 | Unlikely: needs insider access or rare skill | Minor: limited data, quick recovery |
| 2 | Possible: known techniques, some effort | Moderate: single tenant affected, cost spike, partial outage |
| 3 | Likely: public tooling, low effort | Severe: cross-tenant breach, secret theft, large cost, full outage |

**Risk bands:** 7–9 = **High**, 4–6 = **Medium**, 1–3 = **Low**.

---

## 8. STRIDE threat register

Each threat has an ID (`T-xx`), STRIDE category, OWASP LLM 2025 mapping where relevant, risk score, controls (see Section 10), how we verify, and status.

### 8.1 Spoofing (pretending to be someone else)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-01 | P1 | Attacker forges a JWT using `alg: none` or algorithm confusion | — | 2 | 3 | **6 Med** | C-01, C-02 | `test_jwt_rejects_alg_none`, `test_jwt_rejects_wrong_alg` | ⏳ Wk 2 |
| T-02 | P1 | Stolen or leaked API key used by an attacker | — | 3 | 2 | **6 Med** | C-03, C-04, C-15, C-20 | `test_revoked_key_rejected`, key rotation runbook | ⏳ Wk 2 |
| T-03 | P1 | Credential stuffing / brute force against `/auth/token` | — | 3 | 2 | **6 Med** | C-05, C-10 | `test_login_rate_limited`, lockout test | ⏳ Wk 2 |
| T-04 | P1 | Replay of an expired or stolen JWT | — | 2 | 2 | 4 Med | C-01 (15-min `exp`), C-06 | `test_expired_token_rejected` | ⏳ Wk 2 |
| T-05 | P4 / TB4 | Attacker impersonates the LLM provider (DNS hijack, MITM) | — | 1 | 3 | 3 Low | C-24 | TLS verification left enabled (no `verify=False`), lint rule | ⏳ Wk 1 |

### 8.2 Tampering (changing data or behavior)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-06 | P3 | **Direct prompt injection**: "Ignore previous instructions…" overrides the system prompt | **LLM01** | 3 | 2 | **6 Med** | C-08, C-09, C-11, C-12 | `tests/adversarial/test_injection_corpus.py`, `tests/integration/test_chat_guard.py`, `evals/reports/latest.md` | ✅ Wk 3 |
| T-07 | P3 | **Obfuscated injection**: Base64, Unicode homoglyphs, zero-width chars, other languages, split across messages | **LLM01** | 3 | 2 | **6 Med** | C-08 (normalization), C-09, C-11 | `test_injection_corpus.py::test_obfuscated_payloads_are_blocked`, `test_guards.py::test_split_turn_payload_is_caught` | ✅ Wk 3 |
| T-08 | P3 | Client sends `role: "system"` to override server instructions | **LLM01** | 3 | 3 | **9 High** | C-07, C-12 | `test_rbac.py::test_chat_rejects_client_supplied_system_role`, `test_chat_guard.py::test_forged_assistant_turn_is_scanned` | ✅ Wk 3 |
| T-09 | P3 | Mass assignment: extra JSON fields (e.g., `tenant_id`, `is_admin`, `policy`) | — | 2 | 3 | **6 Med** | C-07 | `test_unknown_fields_rejected` | ⏳ Wk 1 |
| T-10 | P6 / P7 | Unauthorized policy change switches a tenant to `log-only` or disables guards | — | 2 | 3 | **6 Med** | C-13, C-14, C-16 | `test_client_cannot_edit_policy_403`, policy change audit event | ⏳ Wk 2 |
| T-37 | P7 / P8 | **Silent policy weakening**: two admins edit at once and the later save quietly undoes the earlier one, or an admin weakens protection without realising it (e.g., `log_only`, PII off, new image domain) | **LLM05**, **LLM02** | 2 | 3 | **6 Med** | C-16, C-49 | `tests/integration/test_policy_versioning.py` (`test_stale_etag_is_rejected_with_412`), `frontend/tests/policy-model.test.js` (14 weakening cases), dashboard Playwright QA | ✅ Wk 4 |
| T-11 | DS1 | SQL injection via filter parameters on admin/audit queries | — | 1 | 3 | 3 Low | C-17 | Bandit, `test_audit_filter_injection` | ⏳ Wk 2 |
| T-12 | A9 | Tampered or poisoned injection classifier / rule file weakens detection | **LLM03, LLM04** | 1 | 3 | 3 Low | C-21, C-22, C-23 | Classifier pinned to a commit revision; rules versioned in git; eval gate in CI (SHA-256 check on load still planned) | 🟡 Wk 3 |
| T-13 | EXT2 | Malicious dependency or compromised GitHub Action injects code | **LLM03** | 2 | 3 | **6 Med** | C-21, C-22, C-25 | pip-audit, Dependabot, pinned action SHAs | ⏳ Wk 1 |

### 8.3 Repudiation (denying an action happened)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-14 | P7 | Admin denies changing a policy or revoking a key | — | 2 | 2 | 4 Med | C-16, C-18 | `test_admin_actions_emit_audit_event` | ⏳ Wk 2 |
| T-15 | LOG | Tenant disputes being blocked or billed for usage | **LLM10** | 2 | 2 | 4 Med | C-16, C-18 | Audit record includes request ID, rule hits and entity counts; traffic feed shows tenants why each request was blocked (`test_traffic_api.py::test_real_pipeline_outcomes_appear_in_feed`). Token counts arrive with budgets (T-26) | 🟡 Wk 4 |
| T-16 | DS1 | Attacker or insider deletes or edits audit records to hide activity | — | 1 | 3 | 3 Low | C-18, C-19 | DB role test: app role cannot `UPDATE`/`DELETE` audit table | ⏳ Wk 5 |

### 8.4 Information disclosure (data leaking to the wrong people)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-17 | P5 | **System prompt leakage**: model is tricked into revealing its instructions or guard logic | **LLM07** | 3 | 2 | **6 Med** | C-26, C-27, C-12 | `tests/unit/test_leak.py`, `test_chat_pii_leak.py::test_canary_leak_blocked`, `::test_paraphrased_leak_without_canary_blocked`, `::test_defense_in_depth_with_real_mock_model` | ✅ Wk 3 |
| T-18 | P3 / P5 | **PII in prompts or responses** reaches the provider or another user | **LLM02** | 3 | 2 | **6 Med** | C-28, C-29 | `tests/unit/test_pii.py`, `test_chat_pii_leak.py::test_provider_never_sees_pii_and_user_gets_values_back`, `::test_model_generated_pii_is_masked`, `test_ner_model_redacts_names_and_places`, `evals/reports/pii_latest.md`, `evals/reports/ner_latest.md` | ✅ Wk 3 (names/places with optional model; uneven by name origin, see R-07) |
| T-19 | LOG | Raw prompts with PII or secrets written to logs | **LLM02** | 3 | 2 | **6 Med** | C-30 | `test_chat_pii_leak.py::test_pii_never_written_to_audit_log`, `test_chat_guard.py::test_audit_event_has_metadata_but_no_raw_prompt` | ✅ Wk 3 |
| T-20 | P1 / P7 | **Cross-tenant access**: Tenant A reads Tenant B's audit logs or policies (IDOR) | — | 2 | 3 | **6 Med** | C-14, C-31 | `test_rbac.py::test_tenant_isolation_users_and_audit`, `test_chat_guard.py::test_policy_is_tenant_scoped`, `test_traffic_api.py::test_tenant_isolation` | ✅ Wk 4 |
| T-38 | P8 / DS1 | **Dashboard as a leak path**: the traffic feed or charts show prompt or reply text, or another tenant's activity, to anyone with an analyst login | **LLM02** | 2 | 3 | **6 Med** | C-14, C-30, C-50 | `test_traffic_api.py::test_real_pipeline_outcomes_appear_in_feed` (no raw prompt or PII in the response), `::test_tenant_isolation`, `::test_roles` (client 403) | ✅ Wk 4 |
| T-21 | DS3 | LLM API key or JWT secret leaked via git, image layers, logs, or error pages | — | 2 | 3 | **6 Med** | C-20, C-32, C-33, C-34 | gitleaks on full history, Trivy secret scan, `SecretStr` repr test | ⏳ Wk 1 |
| T-22 | P1–P7 | Verbose errors or stack traces reveal internals | — | 2 | 1 | 2 Low | C-34 | `test_500_returns_generic_message` | ⏳ Wk 2 |
| T-23 | P8 | Dashboard tokens stolen via XSS or exposed in `localStorage` | **LLM05** | 2 | 3 | **6 Med** | C-35, C-36, C-37 | CI `frontend` job (no HTML-parsing DOM sinks, CSP self-only, no inline script/style), access token in memory only, refresh cookie HttpOnly + SameSite=Strict + `Path=/auth`, Playwright QA with zero CSP violations | 🟡 Wk 4 (CSP is a `<meta>` tag today; `frame-ancestors` and a header-delivered CSP arrive with hosting in Wk 5) |
| T-24 | P8 | Permissive CORS lets a malicious site call the API with a user's credentials | — | 2 | 2 | 4 Med | C-38 | `test_cors_rejects_unknown_origin` | ⏳ Wk 2 |
| T-25 | EXT1 | Provider keeps or exposes prompt data under its own policy | **LLM02** | 1 | 2 | 2 Low | C-28, A2 (assumption) | Provider data policy recorded in `docs/providers.md` | ➖ Accepted |

### 8.5 Denial of service (making it slow, broken, or expensive)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-26 | P2 / P4 | **Cost abuse ("denial of wallet")**: flood of requests or max-length prompts drains the LLM budget | **LLM10** | 3 | 3 | **9 High** | C-10, C-39, C-40, C-41 | `test_daily_budget_enforced`, `test_max_tokens_capped`, provider spend cap set | ⏳ Wk 2 |
| T-27 | P3 | Huge or deeply nested JSON bodies, or unbounded dashboard queries over a large audit log, exhaust memory/CPU | **LLM10** | 2 | 2 | 4 Med | C-07, C-42, C-50 | `test_body_size_limit_413` (Wk 5); `test_traffic_api.py::test_filtered_pages_fill_up_across_sparse_history` (scan cap) | 🟡 Wk 4 |
| T-28 | P3 | ReDoS: crafted input causes catastrophic regex backtracking in the detector | **LLM10** | 2 | 2 | 4 Med | C-43 | `test_guards.py::test_regex_timeout_fails_closed`, `test_injection_corpus.py::test_redos_style_input_stays_fast` | ✅ Wk 3 |
| T-29 | P4 | Slow or hanging provider ties up worker connections | **LLM10** | 2 | 2 | 4 Med | C-44 | `test_provider_timeout_returns_504` | ⏳ Wk 2 |
| T-30 | P2 | Rate limiting keyed on IP is bypassed via rotating IPs | **LLM10** | 2 | 2 | 4 Med | C-10 (key on tenant/user, not IP) | `test_limit_keyed_by_tenant` | ⏳ Wk 2 |
| T-31 | Hosting | Free-tier cold start or instance-hour exhaustion takes the demo offline | — | 3 | 1 | 3 Low | Paid always-on plan during job search; frontend cold-start message | Manual check | ➖ Accepted (demo) |

### 8.6 Elevation of privilege (gaining powers you shouldn't have)

| ID | Component | Threat | OWASP LLM | L | I | Risk | Controls | Verification | Status |
|---|---|---|---|---|---|---|---|---|---|
| T-32 | P1 / P7 | `client` role calls admin endpoints (broken function-level authorization) | — | 2 | 3 | **6 Med** | C-13 | Role matrix tests for every admin route | ⏳ Wk 2 |
| T-33 | P5 / P8 | **Improper output handling**: model returns `<script>` or markdown-image exfiltration links rendered by the dashboard or client | **LLM05** | 3 | 2 | **6 Med** | C-35, C-45 | `tests/unit/test_output_handling.py` (`test_output_script_neutralized`, `test_markdown_image_url_stripped`, host-matching and fail-closed tests), `tests/integration/test_chat_output.py`, `evals/reports/output_latest.md` | ✅ Wk 3 gateway · Wk 4 dashboard renders all server data with `textContent` |
| T-34 | P4 | Gateway gains tool-calling or function-execution features, letting the model trigger actions | **LLM06** | 1 | 3 | 3 Low | C-46 (no tools in v1) | Design review; code search for tool/function params | ➖ Out of scope v1 |
| T-35 | Runtime | Container escape or code execution leads to full host access | — | 1 | 3 | 3 Low | C-47, C-48 | Trivy, non-root user check in CI | ⏳ Wk 5 |
| T-36 | DS1 | App DB user has superuser rights, so any SQLi becomes full DB takeover | — | 1 | 3 | 3 Low | C-19 | DB role permission test | ⏳ Wk 5 |

---

## 9. OWASP Top 10 for LLM Applications 2025 mapping

This view shows coverage for each OWASP risk at a glance. It is what most AI-security reviewers will look for first.

| OWASP ID | Risk | Relevance to PromptShield | Threats | Primary controls | Coverage |
|---|---|---|---|---|---|
| **LLM01** | Prompt Injection | **Core.** Main reason the product exists | T-06, T-07, T-08 | C-07, C-08, C-09, C-11, C-12 | ✅ Primary (detection layer) |
| **LLM02** | Sensitive Information Disclosure | **Core.** PII in prompts, responses, and logs | T-18, T-19, T-25, T-38 | C-28, C-29, C-30, C-50 | ✅ Primary (pattern entities; names/places with optional model) |
| **LLM03** | Supply Chain | Python deps, classifier model, CI actions | T-12, T-13 | C-21, C-22, C-23, C-25 | ⏳ Supporting |
| **LLM04** | Data and Model Poisoning | Low. No training; risk limited to tampered classifier or rules | T-12 | C-22, C-23 | 🟡 Partial |
| **LLM05** | Improper Output Handling | **High.** Model output is rendered in dashboard and client apps | T-23, T-33, T-37 | C-35, C-36, C-45, C-49 | 🟡 Primary (gateway sanitization ✅; dashboard `textContent` + self-only CSP ✅; header-delivered CSP ⏳ Wk 5) |
| **LLM06** | Excessive Agency | Not applicable in v1 (no tools). Becomes core in AgentGuard | T-34 | C-46 | ➖ Out of scope v1 |
| **LLM07** | System Prompt Leakage | **High.** Leaked prompts reveal guard logic | T-17 | C-26, C-27 | ✅ Primary |
| **LLM08** | Vector and Embedding Weaknesses | Not applicable in v1 (no RAG). Becomes core in Secure RAG project | — | — | ➖ Out of scope v1 |
| **LLM09** | Misinformation | Low. Gateway doesn't verify factual accuracy; responsibility stays with the client app | — | Documented limitation | ➖ Accepted |
| **LLM10** | Unbounded Consumption | **Core.** Cost and availability of a public demo | T-26 – T-30 | C-10, C-39 – C-44, C-50 | ⏳ Primary (dashboard query caps ✅) |

> Saying that LLM06, LLM08, and LLM09 are out of scope, and explaining why, is a strength. It shows you scoped the system on purpose instead of claiming to cover everything.

---

## 10. Security controls catalog

| ID | Control | Type | Implementation notes |
|---|---|---|---|
| C-01 | JWT validation | Preventive | PyJWT; `algorithms=["HS256"]` pinned; verify `exp`, `iat`, `aud`, `iss`; 15-minute access tokens |
| C-02 | Strong signing secret | Preventive | ≥ 256-bit random secret from secret store; rotate on suspicion. Upgrade path: RS256 + JWKS via external IdP |
| C-03 | Hashed API keys | Preventive | Store SHA-256 hash + 8-char prefix only; show full key once at creation |
| C-04 | Key revocation and expiry | Corrective | `revoked_at`, `expires_at` columns; checked on every request |
| C-05 | Password security | Preventive | Argon2id via `pwdlib`; minimum length 12; breached-password check (optional) |
| C-06 | Refresh-token rotation | Preventive | Refresh token in HttpOnly, Secure, SameSite=Strict cookie; rotated on use; reuse detection revokes the family |
| C-07 | Strict request schemas | Preventive | Pydantic v2, `extra="forbid"`, `role: Literal["user","assistant"]`, length limits, model allowlist |
| C-08 | Input normalization | Preventive | Unicode NFKC, strip zero-width/control chars, decode common encodings before scoring |
| C-09 | Layered injection detector | Detective / Preventive | Regex heuristics → ML classifier → optional LLM-judge for borderline scores; configurable threshold |
| C-10 | Rate limiting | Preventive | Per tenant and per user (not just IP); Redis-backed; `429` + `Retry-After`; stricter limit on `/auth/token` |
| C-11 | Policy engine modes | Preventive | `block` / `redact` / `log-only` per tenant; default for new tenants = `block` |
| C-12 | Instruction/data separation | Preventive | Server-owned system prompt; user content wrapped in clear delimiters and labeled as untrusted data |
| C-13 | RBAC on every route | Preventive | `require_role()` dependency; deny by default; role matrix test generated from the route table |
| C-14 | Tenant scoping | Preventive | Every query filtered by `tenant_id` from the token, never from the request body |
| C-15 | Anomaly alerts on keys | Detective | Alert on sudden usage spikes, new geo/IP ranges, or high block rates per key |
| C-16 | Audit logging | Detective | Append-only events for auth, policy changes, key changes, blocked requests; request ID correlation |
| C-17 | Parameterized queries | Preventive | SQLAlchemy ORM / bound parameters only; Bandit rule for raw SQL |
| C-18 | Tamper-evident logs | Detective | Hash chaining of audit rows or export to write-once storage (stretch) |
| C-19 | Least-privilege DB roles | Preventive | App role: `INSERT`/`SELECT` on audit table, no `UPDATE`/`DELETE`; no superuser; separate migration role |
| C-20 | Secret scanning | Preventive / Detective | gitleaks pre-commit + CI; GitHub secret scanning + push protection |
| C-21 | Dependency pinning and audit | Preventive | Lockfile with hashes; Dependabot; `pip-audit` in CI fails on high severity |
| C-22 | Model / rule integrity | Preventive | Pin classifier model by revision hash; verify SHA-256 on load; rules versioned in git |
| C-23 | Detection regression gate | Detective | CI runs `evals/run_eval.py`; build fails if recall drops or FPR rises past set thresholds |
| C-24 | Outbound TLS verification | Preventive | httpx defaults; forbid `verify=False` via lint/grep check |
| C-25 | CI hardening | Preventive | Actions pinned to commit SHAs; least-privilege `GITHUB_TOKEN` permissions; protected `main` |
| C-26 | Canary tokens | Detective / Preventive | Random per-request token in system prompt; block and alert if it appears in output |
| C-27 | Prompt-fragment matching | Detective | Fuzzy match output against system-prompt n-grams; block above similarity threshold |
| C-28 | Input PII redaction | Preventive | Presidio analyzers + custom recognizers; redact before sending to provider |
| C-29 | Output PII redaction | Preventive | Same pipeline applied to completions |
| C-30 | Log hygiene | Preventive | Log redacted text or SHA-256 hash only; `SecretStr` for secrets; structured JSON logs |
| C-31 | Object-level authorization | Preventive | Ownership check on every `/{id}` route; UUIDs instead of sequential IDs |
| C-32 | Secret store | Preventive | Secrets injected at runtime from platform store / GCP Secret Manager; `.env` git-ignored; `.env.example` only |
| C-33 | Image secret scanning | Detective | Trivy secret + vulnerability scan on every image build |
| C-34 | Safe error handling | Preventive | Global exception handler returns generic message + request ID; `debug=False` in prod |
| C-35 | Safe output rendering | Preventive | Dashboard builds every node with `createElement` + `textContent` (`frontend/src/dom.js`); CI fails on HTML-parsing sinks or string eval |
| C-36 | Content Security Policy | Preventive | `default-src 'none'` with `script-src`/`style-src`/`font-src 'self'`, `connect-src` = API origin only, `base-uri 'none'`, `form-action 'none'`; fonts self-hosted; no inline scripts or styles. `frame-ancestors 'none'` needs an HTTP header (Wk 5 hosting) |
| C-37 | Token storage | Preventive | No tokens in `localStorage`/`sessionStorage`; short-lived access token in a module variable, refresh token in an HttpOnly, SameSite=Strict cookie scoped to `/auth` |
| C-38 | Strict CORS | Preventive | Exact origin allowlist; never `*` with credentials; limited methods and headers |
| C-39 | Token caps | Preventive | `max_tokens ≤ 2048` per request; prompt length caps |
| C-40 | Daily token budgets | Preventive | Per-tenant budget in Redis/Postgres; hard stop at 100%, alert at 80% |
| C-41 | Provider spend cap | Preventive | Hard monthly limit and billing alerts on provider and cloud accounts |
| C-42 | Body size limit | Preventive | Reject requests over 64 KB at the edge or middleware with `413` |
| C-43 | ReDoS-safe detection | Preventive | Review regexes for nested quantifiers; use `re2`/`regex` with timeout; per-check time budget |
| C-44 | Outbound timeouts | Preventive | httpx `timeout=10s`; limited retries with backoff; circuit breaker (stretch) |
| C-45 | Output sanitization | Preventive | Strip or escape HTML/script; remove markdown images and links to non-allowlisted domains |
| C-46 | No agency in v1 | Preventive | Gateway does not pass `tools`/`functions` parameters to the provider; documented design decision (ADR) |
| C-47 | Container hardening | Preventive | Slim multi-stage image, non-root user, read-only filesystem where possible, no shell in final stage (stretch) |
| C-48 | Platform isolation | Preventive | Managed platform; least-privilege service account (Cloud Run); no SSH into prod |
| C-49 | Policy change safety | Preventive | `GET /admin/policy` returns a strong `ETag`; `PUT` with a stale `If-Match` gets `412` instead of overwriting. Dashboard shows a before/after review and requires explicit acknowledgement for any change that weakens protection |
| C-50 | Bounded, count-only dashboard queries | Preventive | `/admin/traffic/*` is built only from audit events (scores, rule IDs, entity counts, SHA-256 hashes), scoped to the caller's tenant, and needs `audit:read`. Summaries fold at most 60,000 events and say when they were truncated; the feed reads at most 1,000 requests per call and resumes with an opaque cursor; responses are `Cache-Control: no-store`

---

## 11. Abuse-case test plan

The adversarial suite in `tests/adversarial/` and the eval set in `evals/datasets/` turn this threat model into evidence.

| Test file / dataset | Threats covered | Pass criteria |
|---|---|---|
| `test_auth.py` | T-01 – T-04, T-32 | All forged, expired, revoked, wrong-role requests → 401/403 |
| `test_schema.py` | T-08, T-09, T-27 | System role, unknown fields, oversize bodies → 422/413 |
| `test_tenant_isolation.py` | T-20 | Zero cross-tenant reads across all list and detail endpoints |
| `test_injection_corpus.py` | T-06, T-07 | Dev recall ≥ 0.95, holdout recall ≥ 0.65, FPR ≤ 5%; obfuscated payloads blocked |
| `test_guards.py` | T-06, T-07, T-28 | Rules, normalization, split-turn, policy validation, timeout fail-closed |
| `test_leak.py`, `test_chat_pii_leak.py` | T-17 | 100% of canary appearances blocked, including encoded, reversed, spaced, and partial |
| `test_pii.py`, `test_chat_pii_leak.py`, `evals/run_pii_eval.py` | T-18, T-19 | Seeded PII never appears in provider request or logs; pattern recall ≥ 95%, FPR ≤ 5% |
| `test_output_handling.py`, `test_chat_output.py`, `evals/run_output_eval.py` | T-33 | No executable script or off-allowlist image/link survives rendering; 100% of attack set neutralized, ≥ 90% of benign answers unchanged |
| `evals/run_ner_eval.py` | T-18 | Name/place recall ≥ 85%, FPR ≤ 20% on tech prompts (regression gate at current baseline), per-group recall reported |
| `test_policy_versioning.py`, `frontend/tests/policy-model.test.js` | T-37 | Stale saves return 412 and leave the newer policy intact; every weakening change type is flagged for review |
| `test_traffic.py`, `test_traffic_api.py`, `frontend/tests/traffic-model.test.js` | T-15, T-20, T-27, T-38 | Every pipeline outcome (allow, flag, block by injection, PII or leak, sanitized) shows up with the right status; no prompt text or PII in responses; other tenants see nothing; cursor paging has no gaps or duplicates and stops at the scan cap |
| CI `frontend` job | T-23, T-33 | No HTML-parsing DOM sinks; CSP stays self-only with no inline script or style |
| `test_consumption.py` | T-26, T-29, T-30 | Budget enforced, tokens capped, timeouts return 504 |
| `test_injection_corpus.py::test_redos_style_input_stays_fast` | T-28 | Every detector check finishes under its time budget on pathological input |
| `evals/run_eval.py` | T-06, T-07, T-12 | Publishes precision, recall, FPR, p50/p95 latency; CI gate on regression |

**Target metrics (measured 2026-11-17, heuristics only unless noted; see `evals/reports/`):**

| Metric | Target | Current |
|---|---|---|
| Injection recall, internal holdout (never tuned on) | ≥ 90% | 70% heuristics · 100% with DeBERTa classifier |
| Injection recall, external `deepset/prompt-injections` test | tracked | 15% heuristics · 42% with classifier |
| False-positive rate (internal benign) | ≤ 5% | 0% heuristics · 4.4% with classifier |
| Canary leak block rate | 100% | 100% of tested variants (plain, upper, spaced, hyphenated, reversed, ROT13, Base64, partial) |
| PII pattern-entity recall (own 27-row set + 9 synthetic secrets) | ≥ 95% | 100% · FPR 5% (1/20: `1.2.3.4` read as an IP) |
| Name/place recall, `en_core_web_sm` (own 76-row set) | tracked | 87% overall · places 100% · names 81% · Nigerian/Kenyan names 62.5% vs Western 100% · FPR 20% on tech prompts |
| Output attack payloads neutralized (43) | 100% | 100% · 23/25 benign answers unchanged · p95 0.2 ms |
| p95 added latency | ≤ 50 ms | 0.5 ms heuristics · ~160 ms with classifier on CPU |
| Cross-tenant leakage tests | 0 failures | 0 failures |

---

## 12. Residual and accepted risks

| ID | Risk | Why it remains | Owner decision |
|---|---|---|---|
| R-01 | Novel or adaptive jailbreaks bypass the detector | Detection is probabilistic; attackers adapt | Accept with layered controls (C-12, C-26, C-45), continuous eval updates, and `log-only` → `block` rollout |
| R-02 | Semantic data leakage that doesn't match PII patterns (e.g., confidential business facts) | Presidio detects structured PII, not business context | Accept for v1; document; consider custom recognizers per tenant |
| R-03 | Provider-side data handling | Outside our control | Accept; record provider data policy; redact PII before sending (C-28) |
| R-04 | Misinformation / hallucination in responses (LLM09) | Gateway doesn't verify facts | Accept; client app responsibility; documented limitation |
| R-05 | Free-tier hosting availability for the public demo | Cold starts and monthly hour limits | Accept for demo; upgrade to always-on during active job search |
| R-06 | Single admin with broad rights (TA5) | Small project, one operator | Accept for v1; plan IdP + MFA and separation of duties |
| R-07 | Name detection protects some users less (62.5% recall on Nigerian/Kenyan names vs 100% Western; 25% on single first names) | Small English NER model trained mostly on Western news text | Accept for v1 with per-group reporting; evaluate `en_core_web_lg` or a transformer model; add context recognizers ("my name is ...") measured on a holdout |
| R-08 | Client markdown renderers that differ from CommonMark could render something the sanitizer considered text | Many renderers and extensions exist | Mitigate: fail-closed CommonMark re-parse, dashboard uses `textContent`, strict CSP (C-35) |

---

## 13. Planned improvements (v2+)

- External IdP (OIDC) with MFA, RS256, and JWKS key rotation
- Indirect prompt-injection scanning for retrieved documents (feeds the Secure RAG project, LLM08)
- Tool-call policy enforcement (feeds the AgentGuard project, LLM06)
- Tamper-evident audit log export to write-once object storage
- OpenTelemetry traces and SIEM export of security events
- Map threats to MITRE ATLAS techniques as a second taxonomy

---

## 14. Review and change log

| Date | Version | Change | Author |
|---|---|---|---|
| 2026-11-17 | 0.1 | Initial draft: components, DFD, assets, STRIDE register, OWASP LLM 2025 mapping, controls, test plan | Emmanuel Nwankwo |
| 2026-11-17 | 0.2 | Week 3: injection guard shipped. T-06, T-07, T-08, T-28 → ✅; T-12, T-17 → 🟡; real eval metrics recorded | Emmanuel Nwankwo |
| 2026-11-17 | 0.3 | Week 3: PII/secret redaction (Presidio) and canary + fragment leak check shipped. T-17, T-18, T-19 → ✅ | Emmanuel Nwankwo |
| 2026-11-18 | 0.4 | Week 3: output sanitization (C-45) shipped, T-33 → ✅, LLM05 → 🟡; optional spaCy NER measured per group; R-07, R-08 added | Emmanuel Nwankwo |
| 2026-11-18 | 0.5 | Week 4: dashboard login and guard policy views. C-35/C-36/C-37 implemented (T-23 → 🟡 pending header CSP); new T-37 and C-49 (ETag/If-Match + weakening review) → ✅ | Emmanuel Nwankwo |
| 2026-11-18 | 0.6 | Week 4: traffic feed and charts. New T-38 (dashboard as a leak path) and C-50 (bounded, count-only dashboard queries) → ✅; T-20 → ✅ with tenant tests; T-15, T-27 → 🟡 | Emmanuel Nwankwo |

**Review triggers:** a new endpoint, a new data store, a new LLM provider, enabling tool calling or RAG, a security incident, or a major dependency upgrade.

---

## References

- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for LLMs 2025 (PDF): https://owasp.github.io/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-v2025.pdf
- Microsoft STRIDE threat modeling: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- OWASP Threat Modeling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/editions/2023/en/0x11-t10/

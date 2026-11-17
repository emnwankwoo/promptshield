# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| main | ✅ |

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private vulnerability reporting
(Security tab → "Report a vulnerability") or email `<your-security-email>`.

Include steps to reproduce, the impact, and any proof-of-concept payloads. You can expect an
acknowledgement within 3 business days and a status update within 10 business days.

## Scope

In scope: the code in this repository and the official demo deployment.

Out of scope: denial-of-service or load testing against the demo, attacks that only run up the
demo's LLM bill, social engineering, and vulnerabilities in third-party LLM providers.

## Secret rotation runbook

1. **JWT secret leaked:** generate a new `PS_JWT_SECRET`, update it in the platform secret store,
   redeploy. All access tokens become invalid immediately; users sign in again.
2. **Refresh tokens suspected stolen:** revoke all rows in `refresh_tokens` for the affected
   user(s) (or all users), then review `audit_events` for `auth.refresh_reuse`.
3. **LLM provider key leaked:** revoke it in the provider console first, then issue a new key and
   update the secret store. Check provider usage logs for the exposure window.
4. Record the incident and any threat model changes in `THREAT_MODEL.md`.

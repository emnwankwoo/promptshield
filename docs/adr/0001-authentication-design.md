# ADR-0001: Authentication and session design

- **Status:** Accepted
- **Date:** 2026-11-17

## Context

PromptShield serves two kinds of callers: people using the dashboard, and applications calling
`/v1/chat`. We need authentication that is safe against token theft (T-02), forgery (T-01),
brute force (T-03), and XSS (T-23), and that a single developer can run without an external
identity provider in v1.

## Decision

1. **Short-lived JWT access tokens** (15 minutes, HS256, algorithm pinned, all standard claims
   required) sent as `Authorization: Bearer`.
2. **Opaque refresh tokens**, not JWTs. They are random 256-bit values stored only as SHA-256
   hashes, delivered in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie scoped to `/auth`.
3. **Rotation with reuse detection:** every refresh issues a new token and revokes the old one.
   If a revoked token is presented again, the whole token family is revoked.
4. **Per-request user check:** the user row is loaded on every request so deactivation and role
   changes apply instantly, at the cost of one indexed DB lookup.
5. **Permission-based RBAC:** roles map to permissions in one place; routes depend on permissions.

## Alternatives considered

- **Long-lived JWTs only:** simpler, but a stolen token stays valid until expiry and can't be revoked.
- **JWT refresh tokens:** can't be revoked without a denylist, which is just a DB table anyway.
- **Tokens in `localStorage`:** readable by any injected script. Rejected.
- **External IdP (Auth0, Keycloak, Entra ID) now:** best long-term choice for MFA and SSO, but adds
  setup cost before the MVP ships. Planned for v2 with RS256 and JWKS.

## Consequences

- One extra DB query per authenticated request.
- Dashboard and API must share a site for the `SameSite=Strict` cookie to work in production.
- Rotating the JWT secret logs everyone out, which is acceptable and documented in `SECURITY.md`.

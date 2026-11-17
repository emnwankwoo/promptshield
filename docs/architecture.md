# Architecture

See [THREAT_MODEL.md](../THREAT_MODEL.md) section 2 for the full data flow diagram and trust boundaries.

## Authentication flow

```mermaid
sequenceDiagram
  participant B as Browser (dashboard)
  participant A as PromptShield API
  participant D as Postgres
  B->>A: POST /auth/token (email, password)
  A->>D: load user, verify Argon2 hash, check lockout
  A->>D: store SHA-256(refresh token)
  A-->>B: access JWT (body) + refresh cookie (HttpOnly, SameSite=Strict)
  B->>A: GET /auth/me  (Authorization: Bearer)
  A->>D: re-check user active + role
  A-->>B: identity + permissions
  Note over B,A: 15 minutes later the access token expires
  B->>A: POST /auth/refresh (cookie + X-Requested-By)
  A->>D: revoke old token, store new one (same family)
  A-->>B: new access JWT + new refresh cookie
```

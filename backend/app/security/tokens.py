"""Access tokens (JWT) and refresh tokens (opaque, hashed at rest).

Threat model coverage:
- T-01 forged JWTs: algorithm is pinned; "none" and other algorithms are rejected.
- T-04 replay: 15-minute expiry; required claims; token ``type`` must be "access".
- T-02 stolen refresh tokens: stored only as SHA-256 hashes, rotated on every use.
"""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt
from pydantic import BaseModel, ValidationError

from app.config import get_settings
from app.security.roles import Role

REQUIRED_CLAIMS = ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]


class TokenError(Exception):
    """Raised for any invalid token. The message is never shown to clients."""


class AccessClaims(BaseModel):
    sub: str
    tid: str
    role: Role
    jti: str
    type: Literal["access"]


def create_access_token(*, user_id: str, tenant_id: str, role: Role) -> tuple[str, int]:
    s = get_settings()
    now = datetime.now(UTC)
    ttl = timedelta(minutes=s.access_token_ttl_minutes)
    payload = {
        "sub": user_id,
        "tid": tenant_id,
        "role": role.value,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
    }
    token = jwt.encode(payload, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)
    return token, int(ttl.total_seconds())


def decode_access_token(token: str) -> AccessClaims:
    s = get_settings()
    try:
        payload = jwt.decode(
            token,
            s.jwt_secret.get_secret_value(),
            algorithms=[s.jwt_algorithm],  # pinned: never trust the token's own "alg"
            audience=s.jwt_audience,
            issuer=s.jwt_issuer,
            options={"require": REQUIRED_CLAIMS},
            leeway=10,  # seconds of clock skew tolerance
        )
        return AccessClaims.model_validate(payload)
    except (jwt.PyJWTError, ValidationError) as exc:
        raise TokenError(type(exc).__name__) from exc


def new_refresh_token() -> tuple[str, str]:
    """Return (raw_token_for_cookie, sha256_hash_for_db)."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_refresh_token(raw)


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()

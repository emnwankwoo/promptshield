"""Threat model T-01, T-04: forged, tampered, and expired JWTs."""

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.config import get_settings
from app.security.roles import Role
from app.security.tokens import TokenError, create_access_token, decode_access_token

SECRET = get_settings().jwt_secret.get_secret_value()


def _claims(**overrides):
    now = datetime.now(UTC)
    base = {
        "sub": "u1",
        "tid": "t1",
        "role": "admin",
        "type": "access",
        "jti": "j1",
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=5),
        "iss": "promptshield",
        "aud": "promptshield-api",
    }
    base.update(overrides)
    return base


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, default=str).encode()).rstrip(b"=").decode()


def test_round_trip():
    token, ttl = create_access_token(user_id="u1", tenant_id="t1", role=Role.CLIENT)
    claims = decode_access_token(token)
    assert claims.sub == "u1" and claims.role is Role.CLIENT and ttl == 900


def test_rejects_alg_none():
    payload = _claims(exp=int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()), iat=0, nbf=0)
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(payload)}."
    with pytest.raises(TokenError):
        decode_access_token(forged)


def test_rejects_wrong_algorithm():
    token = jwt.encode(_claims(), SECRET, algorithm="HS384")
    with pytest.raises(TokenError):
        decode_access_token(token)


def test_rejects_wrong_secret():
    token = jwt.encode(_claims(), "attacker-secret-attacker-secret-attacker", algorithm="HS256")
    with pytest.raises(TokenError):
        decode_access_token(token)


def test_rejects_expired():
    past = datetime.now(UTC) - timedelta(hours=1)
    token = jwt.encode(
        _claims(iat=past, nbf=past, exp=past + timedelta(minutes=15)), SECRET, algorithm="HS256"
    )
    with pytest.raises(TokenError):
        decode_access_token(token)


@pytest.mark.parametrize(
    "claim,value",
    [("aud", "other-api"), ("iss", "evil"), ("type", "refresh"), ("role", "superuser")],
)
def test_rejects_bad_claims(claim, value):
    token = jwt.encode(_claims(**{claim: value}), SECRET, algorithm="HS256")
    with pytest.raises(TokenError):
        decode_access_token(token)


@pytest.mark.parametrize("missing", ["exp", "jti", "sub", "aud"])
def test_rejects_missing_required_claims(missing):
    claims = _claims()
    claims.pop(missing)
    with pytest.raises(TokenError):
        decode_access_token(jwt.encode(claims, SECRET, algorithm="HS256"))


def test_secret_must_be_strong(monkeypatch):
    from pydantic import ValidationError

    from app.config import Settings

    monkeypatch.setenv("PS_JWT_SECRET", "short")
    with pytest.raises(ValidationError):
        Settings()

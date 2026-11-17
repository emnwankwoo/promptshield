"""Authentication routes: login, refresh, logout, me.

Flow
1. POST /auth/token  (OAuth2 password form) -> short-lived access JWT in the body,
   long-lived opaque refresh token in an HttpOnly, Secure, SameSite=Strict cookie.
2. POST /auth/refresh -> rotates the refresh token and returns a new access JWT.
3. POST /auth/logout  -> revokes the refresh token family and clears the cookie.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select, update

from app.config import get_settings
from app.db.models import RefreshToken, User, as_aware
from app.db.session import DB
from app.models.schemas import MeResponse, TokenResponse
from app.security import audit
from app.security.deps import CurrentPrincipal
from app.security.passwords import DUMMY_HASH, verify_password
from app.security.rate_limit import limiter
from app.security.roles import Role
from app.security.tokens import create_access_token, hash_refresh_token, new_refresh_token

router = APIRouter(prefix="/auth", tags=["auth"])
settings = get_settings()

# One generic message for every login failure so attackers can't tell whether
# an email exists, is locked, or is deactivated (account enumeration, T-03).
_BAD_LOGIN = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Incorrect email or password",
    headers={"WWW-Authenticate": "Bearer"},
)
_BAD_REFRESH = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")


def _require_csrf_header(
    x_requested_by: Annotated[str | None, Header(alias=settings.csrf_header_name)] = None,
) -> None:
    """Cookie-authenticated routes need a custom header.

    Browsers won't attach custom headers cross-site without a CORS preflight,
    which our strict CORS allowlist rejects. Together with SameSite=Strict this
    blocks CSRF against /auth/refresh and /auth/logout.
    """
    if x_requested_by != settings.csrf_header_value:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing CSRF header")


def _issue_tokens(db: DB, response: Response, user: User, family_id: str) -> TokenResponse:
    access, expires_in = create_access_token(
        user_id=user.id, tenant_id=user.tenant_id, role=Role(user.role)
    )
    raw, token_hash = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=datetime.now(UTC) + timedelta(days=settings.refresh_token_ttl_days),
        )
    )
    db.commit()
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw,
        max_age=settings.refresh_token_ttl_days * 86400,
        httponly=True,  # JavaScript can't read it, so XSS can't steal it (T-23)
        secure=settings.cookie_secure,
        samesite="strict",
        path="/auth",  # only sent to auth routes
    )
    return TokenResponse(access_token=access, expires_in=expires_in)


def _revoke_family(db: DB, family_id: str) -> None:
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    db.commit()


@router.post("/token", response_model=TokenResponse)
@limiter.limit(settings.login_rate_limit)
def login(
    request: Request,
    response: Response,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: DB,
) -> TokenResponse:
    email = form.username.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    now = datetime.now(UTC)

    if user is None:
        verify_password(form.password, DUMMY_HASH)  # equalize timing
        audit.record(
            db, request, action="auth.login", outcome="failure", detail={"reason": "unknown_user"}
        )
        raise _BAD_LOGIN

    if user.locked_until and as_aware(user.locked_until) > now:
        verify_password(form.password, DUMMY_HASH)
        audit.record(
            db,
            request,
            action="auth.login",
            outcome="failure",
            user_id=user.id,
            tenant_id=user.tenant_id,
            detail={"reason": "locked"},
        )
        raise _BAD_LOGIN

    if not verify_password(form.password, user.password_hash):
        user.failed_login_count += 1
        reason = "bad_password"
        if user.failed_login_count >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            reason = "locked_out"
        db.commit()
        audit.record(
            db,
            request,
            action="auth.login",
            outcome="failure",
            user_id=user.id,
            tenant_id=user.tenant_id,
            detail={"reason": reason},
        )
        raise _BAD_LOGIN

    if not user.is_active:
        audit.record(
            db,
            request,
            action="auth.login",
            outcome="failure",
            user_id=user.id,
            tenant_id=user.tenant_id,
            detail={"reason": "inactive"},
        )
        raise _BAD_LOGIN

    user.failed_login_count = 0
    user.locked_until = None
    tokens = _issue_tokens(db, response, user, family_id=str(uuid.uuid4()))
    audit.record(
        db,
        request,
        action="auth.login",
        outcome="success",
        user_id=user.id,
        tenant_id=user.tenant_id,
    )
    return tokens


@router.post("/refresh", response_model=TokenResponse, dependencies=[Depends(_require_csrf_header)])
def refresh(
    request: Request,
    response: Response,
    db: DB,
    ps_refresh: Annotated[str | None, Cookie(alias=settings.refresh_cookie_name)] = None,
) -> TokenResponse:
    if not ps_refresh:
        raise _BAD_REFRESH
    stored = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(ps_refresh))
    )
    if stored is None:
        raise _BAD_REFRESH

    user = db.get(User, stored.user_id)
    tenant_id = user.tenant_id if user else None

    if stored.revoked_at is not None:
        # A rotated-out token came back: someone copied it. Kill the whole session family.
        _revoke_family(db, stored.family_id)
        audit.record(
            db,
            request,
            action="auth.refresh_reuse",
            outcome="blocked",
            user_id=stored.user_id,
            tenant_id=tenant_id,
            detail={"family_id": stored.family_id},
        )
        raise _BAD_REFRESH

    if as_aware(stored.expires_at) <= datetime.now(UTC) or user is None or not user.is_active:
        raise _BAD_REFRESH

    stored.revoked_at = datetime.now(UTC)  # rotate: each refresh token works exactly once
    db.commit()
    tokens = _issue_tokens(db, response, user, family_id=stored.family_id)
    audit.record(
        db,
        request,
        action="auth.refresh",
        outcome="success",
        user_id=user.id,
        tenant_id=user.tenant_id,
    )
    return tokens


@router.post(
    "/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(_require_csrf_header)]
)
def logout(
    request: Request,
    response: Response,
    db: DB,
    ps_refresh: Annotated[str | None, Cookie(alias=settings.refresh_cookie_name)] = None,
) -> Response:
    if ps_refresh:
        stored = db.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(ps_refresh))
        )
        if stored:
            _revoke_family(db, stored.family_id)
            audit.record(
                db, request, action="auth.logout", outcome="success", user_id=stored.user_id
            )
    response.status_code = status.HTTP_204_NO_CONTENT
    response.delete_cookie(settings.refresh_cookie_name, path="/auth")
    return response


@router.get("/me", response_model=MeResponse)
def me(principal: CurrentPrincipal) -> MeResponse:
    return MeResponse(
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        email=principal.email,
        role=principal.role,
        permissions=sorted(p.value for p in principal.permissions),
    )

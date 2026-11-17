"""FastAPI dependencies for authentication and authorization.

Usage in a route:

    @router.get("/admin/audit")
    def list_audit(
        principal: Annotated[Principal, Depends(require_permissions(Permission.AUDIT_READ))],
    ): ...
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

from app.db.models import User
from app.db.session import DB
from app.security import audit
from app.security.roles import Permission, Role, permissions_for
from app.security.tokens import TokenError, decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


@dataclass(frozen=True)
class Principal:
    """The authenticated caller. Tenant comes from the token, never the request body."""

    user_id: str
    tenant_id: str
    email: str
    role: Role
    permissions: frozenset[Permission]


def get_current_principal(
    db: DB, token: Annotated[str | None, Depends(oauth2_scheme)]
) -> Principal:
    if not token:
        raise _UNAUTHORIZED
    try:
        claims = decode_access_token(token)
    except TokenError:
        raise _UNAUTHORIZED from None

    # Re-check the user on every request so deactivation or role changes take
    # effect immediately instead of waiting for the token to expire.
    user = db.get(User, claims.sub)
    if (
        user is None
        or not user.is_active
        or user.tenant_id != claims.tid
        or user.role != claims.role.value
    ):
        raise _UNAUTHORIZED

    role = Role(user.role)
    return Principal(
        user_id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        role=role,
        permissions=permissions_for(role),
    )


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]


def require_permissions(*required: Permission) -> Callable[..., Principal]:
    """Dependency factory: caller must hold *all* listed permissions."""

    def checker(request: Request, db: DB, principal: CurrentPrincipal) -> Principal:
        missing = set(required) - principal.permissions
        if missing:
            audit.record(
                db,
                request,
                action="authz.denied",
                outcome="denied",
                user_id=principal.user_id,
                tenant_id=principal.tenant_id,
                detail={"path": request.url.path, "missing": sorted(missing)},
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
        return principal

    return checker


def require_roles(*roles: Role) -> Callable[..., Principal]:
    """Coarser alternative when a route is truly role-specific."""

    def checker(principal: CurrentPrincipal) -> Principal:
        if principal.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
        return principal

    return checker

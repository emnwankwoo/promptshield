"""Tenant administration. Every query is scoped to ``principal.tenant_id`` (T-20, C-14)."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.db.models import AuditEvent, RefreshToken, User
from app.db.session import DB
from app.guards.policy import GuardPolicy
from app.guards.store import get_policy, set_policy
from app.models.schemas import AuditEventOut, UserCreate, UserOut
from app.security import audit
from app.security.deps import Principal, require_permissions
from app.security.passwords import hash_password
from app.security.roles import Permission

router = APIRouter(prefix="/admin", tags=["admin"])

CanReadUsers = Annotated[Principal, Depends(require_permissions(Permission.USERS_READ))]
CanWriteUsers = Annotated[Principal, Depends(require_permissions(Permission.USERS_WRITE))]
CanReadAudit = Annotated[Principal, Depends(require_permissions(Permission.AUDIT_READ))]
CanReadPolicy = Annotated[Principal, Depends(require_permissions(Permission.POLICY_READ))]
CanWritePolicy = Annotated[Principal, Depends(require_permissions(Permission.POLICY_WRITE))]


@router.get("/users", response_model=list[UserOut])
def list_users(principal: CanReadUsers, db: DB) -> list[User]:
    return list(db.scalars(select(User).where(User.tenant_id == principal.tenant_id)))


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, request: Request, principal: CanWriteUsers, db: DB) -> User:
    user = User(
        tenant_id=principal.tenant_id,  # always the caller's tenant, never from the body
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        role=body.role.value,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "User already exists") from None
    audit.record(
        db,
        request,
        action="admin.user_created",
        outcome="success",
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        detail={"target_user_id": user.id, "role": user.role},
    )
    return user


@router.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate_user(user_id: str, request: Request, principal: CanWriteUsers, db: DB) -> User:
    user = db.scalar(select(User).where(User.id == user_id, User.tenant_id == principal.tenant_id))
    if user is None:
        # 404 (not 403) for other tenants' users so IDs can't be probed across tenants.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if user.id == principal.user_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot deactivate yourself")
    user.is_active = False
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    db.commit()
    audit.record(
        db,
        request,
        action="admin.user_deactivated",
        outcome="success",
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        detail={"target_user_id": user.id},
    )
    return user


@router.get("/audit", response_model=list[AuditEventOut])
def list_audit(
    principal: CanReadAudit,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    action: Annotated[str | None, Query(max_length=64)] = None,
) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(AuditEvent.tenant_id == principal.tenant_id)
    if action:
        stmt = stmt.where(AuditEvent.action == action)  # bound parameter, not string SQL
    return list(db.scalars(stmt.order_by(AuditEvent.created_at.desc()).limit(limit)))


def _etag(policy: GuardPolicy) -> str:
    """Strong ETag: a hash of the canonical policy JSON. Same policy, same tag."""
    data = json.dumps(policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return '"' + hashlib.sha256(data.encode()).hexdigest()[:32] + '"'


@router.get("/policy", response_model=GuardPolicy)
def read_policy(principal: CanReadPolicy, db: DB, response: Response) -> GuardPolicy:
    policy = get_policy(db, principal.tenant_id)
    response.headers["ETag"] = _etag(policy)
    response.headers["Cache-Control"] = "no-store"
    return policy


@router.put("/policy", response_model=GuardPolicy)
def update_policy(
    body: GuardPolicy,
    request: Request,
    response: Response,
    principal: CanWritePolicy,
    db: DB,
    if_match: Annotated[str | None, Header()] = None,
) -> GuardPolicy | JSONResponse:
    before = get_policy(db, principal.tenant_id)
    # Optimistic concurrency: PUT replaces the whole policy, so without this check a
    # second admin saving an older copy would silently undo the first admin's change.
    # The dashboard always sends If-Match; API scripts may omit it.
    if if_match is not None and if_match.strip() != _etag(before):
        return JSONResponse(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            headers={"ETag": _etag(before)},
            content={
                "detail": "Policy changed since you loaded it. Reload and try again.",
                "code": "policy_conflict",
            },
        )
    set_policy(db, principal.tenant_id, body, updated_by=principal.user_id)
    # Weakening a guard is a high-value attacker goal, so every change is audited
    # with both versions (threat model T-28, C-16).
    audit.record(
        db,
        request,
        action="admin.policy_updated",
        outcome="success",
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        detail={"before": before.model_dump(mode="json"), "after": body.model_dump(mode="json")},
    )
    response.headers["ETag"] = _etag(body)
    return body

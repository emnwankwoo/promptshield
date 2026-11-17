"""Write security events to the audit log (C-16)."""

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.db.models import AuditEvent


def record(
    db: Session,
    request: Request,
    *,
    action: str,
    outcome: str,
    user_id: str | None = None,
    tenant_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEvent(
            action=action,
            outcome=outcome,
            user_id=user_id,
            tenant_id=tenant_id,
            request_id=getattr(request.state, "request_id", None),
            client_ip=request.client.host if request.client else None,
            detail=detail or {},
        )
    )
    db.commit()

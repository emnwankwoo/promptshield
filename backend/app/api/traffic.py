"""Read-only traffic API for the dashboard (audit:read: admin, analyst).

Built entirely from the audit log, scoped to ``principal.tenant_id`` (T-20, C-14).
No prompt or answer text exists to return: events hold counts, scores and hashes only.
"""

import base64
import binascii
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import and_, or_, select

from app.db.models import AuditEvent, User
from app.db.session import DB
from app.security.deps import Principal, require_permissions
from app.security.roles import Permission
from app.traffic import GUARD_ACTIONS, WINDOWS, Event, RequestRecord, fold, summarize

router = APIRouter(prefix="/admin/traffic", tags=["traffic"])

CanReadAudit = Annotated[Principal, Depends(require_permissions(Permission.AUDIT_READ))]

# Upper bound on events folded per summary call, so one tenant's history can't make
# the endpoint slow (T-27). The response says when the cap was hit.
MAX_SUMMARY_EVENTS = 60_000
MAX_SCAN = 1_000


def _to_event(e: AuditEvent) -> Event:
    return Event(
        id=e.id,
        action=e.action,
        outcome=e.outcome,
        request_id=e.request_id,
        user_id=e.user_id,
        created_at=e.created_at if e.created_at.tzinfo else e.created_at.replace(tzinfo=UTC),
        detail=e.detail or {},
    )


def _encode_cursor(e: AuditEvent) -> str:
    ts = e.created_at if e.created_at.tzinfo else e.created_at.replace(tzinfo=UTC)
    raw = f"{ts.isoformat()}|{e.id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        ts_s, event_id = raw.split("|", 1)
        ts = datetime.fromisoformat(ts_s)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid cursor") from None
    if len(event_id) > 36:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid cursor")
    return ts, event_id


def _emails(db: DB, tenant_id: str, user_ids: set[str]) -> dict[str, str]:
    if not user_ids:
        return {}
    rows = db.execute(
        select(User.id, User.email).where(User.tenant_id == tenant_id, User.id.in_(user_ids))
    )
    return {uid: email for uid, email in rows}


def _aware(dt: datetime) -> datetime:
    # SQLite hands back naive UTC; Postgres hands back aware. Compare as aware UTC.
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _anchors(
    db: DB, tenant_id: str, position: tuple[datetime, str] | None, n: int
) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(
        AuditEvent.tenant_id == tenant_id, AuditEvent.action == "guard.injection"
    )
    if position:
        ts, event_id = position
        stmt = stmt.where(
            or_(
                AuditEvent.created_at < ts,
                and_(AuditEvent.created_at == ts, AuditEvent.id < event_id),
            )
        )
    return list(
        db.scalars(stmt.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(n))
    )


def _fold_in_order(
    db: DB, tenant_id: str, anchors: list[AuditEvent]
) -> list[tuple[RequestRecord, AuditEvent]]:
    """Fold each anchor's request, keeping the anchors' (created_at, id) order."""
    by_rid = {a.request_id: a for a in anchors if a.request_id}
    if not by_rid:
        return []
    related = db.scalars(
        select(AuditEvent).where(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.request_id.in_(list(by_rid)),
            AuditEvent.action.in_(GUARD_ACTIONS),
        )
    )
    records = {r.request_id: r for r in fold(_to_event(e) for e in related)}
    return [(records[a.request_id], a) for a in anchors if a.request_id in records]


@router.get("/summary")
def traffic_summary(
    principal: CanReadAudit,
    db: DB,
    response: Response,
    window: Annotated[Literal["24h", "7d"], Query()] = "24h",
) -> dict[str, Any]:
    now = datetime.now(UTC)
    span, step = WINDOWS[window]
    since = now - span - step  # one extra bucket of slack for edge alignment
    rows = list(
        db.scalars(
            select(AuditEvent)
            .where(
                AuditEvent.tenant_id == principal.tenant_id,
                AuditEvent.action.in_(GUARD_ACTIONS),
                AuditEvent.created_at >= since,
            )
            .order_by(AuditEvent.created_at.desc())
            .limit(MAX_SUMMARY_EVENTS + 1)
        )
    )
    truncated = len(rows) > MAX_SUMMARY_EVENTS
    records = fold(_to_event(e) for e in rows[:MAX_SUMMARY_EVENTS])
    response.headers["Cache-Control"] = "no-store"
    return summarize(records, window, now, truncated=truncated)


@router.get("/requests")
def traffic_requests(
    principal: CanReadAudit,
    db: DB,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    status_filter: Annotated[
        Literal["blocked", "flagged", "allowed"] | None, Query(alias="status")
    ] = None,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> dict[str, Any]:
    """Newest requests first. Pass ``next_cursor`` back as ``cursor`` for older ones."""
    # Each request has exactly one guard.injection event, so it is the page anchor.
    # Without a filter one chunk fills the page. With a filter, keep reading older
    # chunks until the page is full or MAX_SCAN anchors were read, so a rare status
    # can't make one call walk the whole audit table (T-27).
    position = _decode_cursor(cursor) if cursor else None  # (aware ts, event id)
    chunk = limit if status_filter is None else min(max(limit * 4, 100), MAX_SCAN)
    page: list[RequestRecord] = []
    page_anchor: dict[str, AuditEvent] = {}
    scanned = 0
    next_cursor: str | None = None
    while True:
        anchors = _anchors(db, principal.tenant_id, position, chunk + 1)
        has_more_rows = len(anchors) > chunk
        anchors = anchors[:chunk]
        scanned += len(anchors)
        for rec, anchor in _fold_in_order(db, principal.tenant_id, anchors):
            if status_filter and rec.status != status_filter:
                continue
            if len(page) == limit:
                # Page is full and at least one more match exists: resume after the last row.
                next_cursor = _encode_cursor(page_anchor[page[-1].request_id])
                break
            page.append(rec)
            page_anchor[rec.request_id] = anchor
        else:
            if not has_more_rows or not anchors:
                break
            position = (_aware(anchors[-1].created_at), anchors[-1].id)
            if len(page) == limit or scanned >= MAX_SCAN:
                # More rows exist but we stop here; the client asks again from this point.
                next_cursor = _encode_cursor(anchors[-1])
                break
            continue
        break

    emails = _emails(db, principal.tenant_id, {r.user_id for r in page if r.user_id})
    response.headers["Cache-Control"] = "no-store"
    return {
        "items": [r.to_dict(emails.get(r.user_id or "")) for r in page],
        "next_cursor": next_cursor,
    }

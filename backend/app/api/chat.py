"""LLM gateway endpoint. The injection guard runs before any model call.

The provider call arrives later in Week 3; until then an allowed request
returns the guard verdict so the pipeline can be tested end to end.
"""

import hashlib
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from app.db.session import DB
from app.guards.injection import Decision, GuardResult
from app.guards.service import get_guard
from app.guards.store import get_policy
from app.models.schemas import ChatRequest
from app.security import audit
from app.security.deps import Principal, require_permissions
from app.security.roles import Permission

router = APIRouter(prefix="/v1", tags=["gateway"])


def _content_hash(body: ChatRequest) -> str:
    # A hash lets investigators match a known prompt to an event without the log
    # ever holding the prompt itself (privacy, threat model T-26 / C-16).
    joined = "\x1e".join(f"{m.role}:{m.content}" for m in body.messages)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def _summary(result: GuardResult, expose: bool) -> dict[str, object]:
    out: dict[str, object] = {
        "decision": result.decision.value,
        "score": result.score,
        "enforced": result.enforced,
    }
    if expose:
        out["rule_ids"] = result.rule_ids
        out["categories"] = result.categories
    return out


@router.post("/chat")
def chat(
    body: ChatRequest,
    request: Request,
    response: Response,
    db: DB,
    principal: Annotated[Principal, Depends(require_permissions(Permission.CHAT_INVOKE))],
) -> object:
    policy = get_policy(db, principal.tenant_id)
    result = get_guard().scan_messages([(m.role, m.content) for m in body.messages], policy)

    audit.record(
        db,
        request,
        action="guard.injection",
        outcome=result.decision.value,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        detail={
            "score": result.score,
            "heuristic_score": result.heuristic_score,
            "classifier_score": result.classifier_score,
            "rule_ids": result.rule_ids,
            "categories": result.categories,
            "would_block": result.would_block,
            "mode": policy.mode,
            "latency_ms": result.latency_ms,
            "messages": len(body.messages),
            "content_sha256": _content_hash(body),
        },
    )

    headers = {"X-PromptShield-Action": result.decision.value}
    if result.decision is Decision.BLOCK:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            headers=headers,
            content={
                "detail": "Request blocked by PromptShield security policy",
                "code": "prompt_injection_detected",
                "request_id": getattr(request.state, "request_id", None),
                "guard": _summary(result, policy.expose_findings),
            },
        )

    response.headers.update(headers)
    return {
        "status": "accepted",
        "tenant_id": principal.tenant_id,
        "messages_received": len(body.messages),
        "guard": _summary(result, policy.expose_findings),
        "detail": "LLM provider call is not implemented yet.",
    }

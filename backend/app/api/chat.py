"""LLM gateway endpoint. Guards and provider call arrive in Week 3."""

from typing import Annotated

from fastapi import APIRouter, Depends

from app.models.schemas import ChatRequest
from app.security.deps import Principal, require_permissions
from app.security.roles import Permission

router = APIRouter(prefix="/v1", tags=["gateway"])


@router.post("/chat")
def chat(
    body: ChatRequest,
    principal: Annotated[Principal, Depends(require_permissions(Permission.CHAT_INVOKE))],
) -> dict[str, object]:
    return {
        "status": "accepted",
        "tenant_id": principal.tenant_id,
        "messages_received": len(body.messages),
        "detail": "Guard pipeline and LLM provider call are not implemented yet.",
    }

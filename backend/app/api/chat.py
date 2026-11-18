"""LLM gateway endpoint: every guard runs here, in order.

    request ─► 1. injection guard ─► 2. PII redaction ─► 3. spotlighted prompt + canary
            ─► 4. provider ─► 5. leak check (canary + fragments) ─► 6. output PII mask
            ─► 7. restore the user's own values ─► 8. output sanitization ─► response

Sanitization runs last on purpose: placeholders like <EMAIL_ADDRESS_1> look like HTML
tags, and the final check should see exactly the text the client will render.

Each step writes an audit event with counts, scores, and hashes only (C-16, C-30).
"""

import hashlib
from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.db.session import DB
from app.guards.injection import Decision, GuardResult
from app.guards.leak import check_output
from app.guards.pii import PlaceholderVault, get_pii_redactor
from app.guards.prompt_builder import build_messages
from app.guards.sanitize import sanitize_output
from app.guards.service import get_guard
from app.guards.store import get_policy
from app.llm.provider import LLMProvider, get_provider
from app.models.schemas import ChatRequest
from app.security import audit
from app.security.deps import Principal, require_permissions
from app.security.roles import Permission

router = APIRouter(prefix="/v1", tags=["gateway"])


def _sha256(parts: Sequence[str]) -> str:
    # A hash lets investigators match a known prompt to an event without the log
    # ever holding the prompt itself (privacy, threat model T-19 / C-30).
    return hashlib.sha256("\x1e".join(parts).encode("utf-8")).hexdigest()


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


def _reject(
    request: Request, code_status: int, code: str, detail: str, guard: dict[str, object]
) -> JSONResponse:
    return JSONResponse(
        status_code=code_status,
        headers={"X-PromptShield-Action": "block"},
        content={
            "detail": detail,
            "code": code,
            "request_id": getattr(request.state, "request_id", None),
            "guard": guard,
        },
    )


@router.post("/chat")
def chat(
    body: ChatRequest,
    request: Request,
    response: Response,
    db: DB,
    principal: Annotated[Principal, Depends(require_permissions(Permission.CHAT_INVOKE))],
    provider: Annotated[LLMProvider, Depends(get_provider)],
) -> object:
    policy = get_policy(db, principal.tenant_id)
    raw = [(m.role, m.content) for m in body.messages]

    def record(action: str, outcome: str, detail: dict[str, object]) -> None:
        audit.record(
            db,
            request,
            action=action,
            outcome=outcome,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id,
            detail=detail,
        )

    # 1. Prompt injection -------------------------------------------------------------
    inj = get_guard().scan_messages(raw, policy)
    record(
        "guard.injection",
        inj.decision.value,
        {
            "score": inj.score,
            "heuristic_score": inj.heuristic_score,
            "classifier_score": inj.classifier_score,
            "rule_ids": inj.rule_ids,
            "categories": inj.categories,
            "would_block": inj.would_block,
            "mode": policy.mode,
            "latency_ms": inj.latency_ms,
            "messages": len(raw),
            "content_sha256": _sha256([f"{r}:{c}" for r, c in raw]),
        },
    )
    guard: dict[str, object] = {"input": _summary(inj, policy.expose_findings)}
    if inj.decision is Decision.BLOCK:
        return _reject(
            request,
            status.HTTP_400_BAD_REQUEST,
            "prompt_injection_detected",
            "Request blocked by PromptShield security policy",
            guard,
        )

    # 2. PII redaction ------------------------------------------------------------------
    vault = PlaceholderVault()
    sent = raw
    if policy.pii_mode != "off":
        redactor = get_pii_redactor()
        redacted = [
            (role, redactor.redact(c, policy.pii_entities, policy.pii_score_threshold, vault))
            for role, c in raw
        ]
        counts = vault.entity_counts
        pii_action = (
            "none"
            if not counts
            else {"redact": "redacted", "block": "block"}.get(policy.pii_mode, "logged")
        )
        guard["pii"] = {"mode": policy.pii_mode, "action": pii_action, "entities": counts}
        if counts:
            record(
                "guard.pii",
                pii_action,
                {"direction": "input", "mode": policy.pii_mode, "entities": counts},
            )
        if counts and policy.pii_mode == "block":
            return _reject(
                request,
                status.HTTP_400_BAD_REQUEST,
                "pii_detected",
                "Request contains personal data blocked by policy",
                guard,
            )
        if policy.pii_mode == "redact":
            sent = redacted

    # 3-4. Spotlighted prompt with canary, then the provider -------------------------------
    built = build_messages(get_settings().system_prompt, sent)
    output = provider.complete(built.messages, body.max_tokens)

    # 5. System-prompt leak check (always on) -------------------------------------------
    leak = check_output(output, built.canary, built.system_text)
    leak_detail: dict[str, object] = {
        "canary_leaked": leak.canary_leaked,
        "canary_view": leak.canary_view,
        "fragment_matches": leak.fragment_matches,
        "fragment_ratio": leak.fragment_ratio,
        "provider": provider.name,
        "output_sha256": _sha256([output]),
    }
    if leak.leaked:
        record("guard.output_leak", "block", leak_detail)
        guard["output"] = {"decision": "block", "reason": "system_prompt_leak"}
        return _reject(
            request,
            status.HTTP_502_BAD_GATEWAY,
            "output_blocked",
            "Model response withheld by PromptShield security policy",
            guard,
        )

    # 6. PII the model produced on its own -------------------------------------------------
    out_counts: dict[str, int] = {}
    if policy.redact_output_pii and policy.pii_mode in ("redact", "block"):
        output, out_counts = get_pii_redactor().mask(
            output, policy.pii_entities, policy.pii_score_threshold
        )

    # 7. Give the user back their own values ------------------------------------------------
    if policy.restore_pii_in_output and policy.pii_mode == "redact":
        output = vault.restore(output)

    # 8. Output sanitization: HTML/script, images and links off the allowlist (C-45) --------
    sanitized: dict[str, int | bool] = {}
    if policy.sanitize_output:
        clean = sanitize_output(output, policy.image_domain_allowlist, policy.link_domain_allowlist)
        output = clean.text
        if clean.changed or clean.fallback:
            sanitized = clean.counts()

    outcome = "sanitized" if sanitized else "allow"
    record(
        "guard.output",
        outcome,
        {**leak_detail, "output_pii": out_counts, "sanitized": sanitized},
    )
    guard["output"] = {"decision": outcome, "pii_masked": out_counts, "sanitized": sanitized}

    response.headers["X-PromptShield-Action"] = inj.decision.value
    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", None),
        "provider": provider.name,
        "output": output,
        "guard": guard,
    }

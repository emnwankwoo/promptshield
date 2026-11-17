"""Per-tenant guard policy (threat model C-11).

``block``    : requests at or above ``block_threshold`` are rejected.
``log_only`` : nothing is rejected, but would-be blocks are audited ("shadow mode"),
               so a team can measure false positives before enforcing.

The output leak check (canary + prompt fragments) has no off switch on purpose:
there is no legitimate reason to send a leaked system prompt to a client.
"""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.guards.pii_types import DEFAULT_PII_ENTITIES, PiiEntity


class GuardPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["block", "log_only"] = "block"
    block_threshold: float = Field(default=0.7, ge=0.3, le=0.99)
    flag_threshold: float = Field(default=0.4, ge=0.1, le=0.95)
    use_classifier: bool = True
    scan_assistant_messages: bool = True  # clients can forge "assistant" turns too
    # Return rule IDs to the caller: handy for demos, but it also helps attackers.
    expose_findings: bool = False

    # PII (C-28, C-29). redact = replace with placeholders before the provider sees it.
    pii_mode: Literal["redact", "block", "log_only", "off"] = "redact"
    pii_entities: list[PiiEntity] = Field(
        default_factory=lambda: list(DEFAULT_PII_ENTITIES), min_length=1, max_length=20
    )
    pii_score_threshold: float = Field(default=0.4, ge=0.2, le=0.95)
    redact_output_pii: bool = True  # PII the *model* produces that the user didn't send
    restore_pii_in_output: bool = True  # put the user's own values back into the answer

    @field_validator("pii_entities")
    @classmethod
    def _unique(cls, v: list[PiiEntity]) -> list[PiiEntity]:
        return list(dict.fromkeys(v))

    @model_validator(mode="after")
    def _thresholds_ordered(self) -> Self:
        if self.flag_threshold >= self.block_threshold:
            raise ValueError("flag_threshold must be lower than block_threshold")
        return self


DEFAULT_POLICY = GuardPolicy()

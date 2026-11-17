"""Per-tenant guard policy (threat model C-11).

``block``    : requests at or above ``block_threshold`` are rejected.
``log_only`` : nothing is rejected, but would-be blocks are audited ("shadow mode"),
               so a team can measure false positives before enforcing.
"""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class GuardPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["block", "log_only"] = "block"
    block_threshold: float = Field(default=0.7, ge=0.3, le=0.99)
    flag_threshold: float = Field(default=0.4, ge=0.1, le=0.95)
    use_classifier: bool = True
    scan_assistant_messages: bool = True  # clients can forge "assistant" turns too
    expose_findings: bool = (
        False  # return rule IDs to the caller (handy for demos, helps attackers)
    )

    @model_validator(mode="after")
    def _thresholds_ordered(self) -> Self:
        if self.flag_threshold >= self.block_threshold:
            raise ValueError("flag_threshold must be lower than block_threshold")
        return self


DEFAULT_POLICY = GuardPolicy()

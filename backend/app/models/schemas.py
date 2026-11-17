"""Request/response schemas. ``extra="forbid"`` blocks mass assignment (T-09, C-07)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.security.roles import Role


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth2 scheme name, not a secret
    expires_in: int


class MeResponse(BaseModel):
    user_id: str
    tenant_id: str
    email: str
    role: Role
    permissions: list[str]


class UserCreate(StrictModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    role: Role


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: Role
    is_active: bool
    created_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    action: str
    outcome: str
    user_id: str | None
    request_id: str | None
    detail: dict[str, object]
    created_at: datetime


class ChatMessage(StrictModel):
    role: Literal["user", "assistant"]  # clients can never send "system" (T-08)
    content: str = Field(min_length=1, max_length=8000)


class ChatRequest(StrictModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)
    model: Literal["gpt-4o-mini", "claude-haiku"] = "gpt-4o-mini"
    max_tokens: int = Field(default=512, ge=1, le=2048)

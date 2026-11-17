"""Application settings loaded from environment variables (prefix ``PS_``).

Secrets are typed as ``SecretStr`` so they print as ``**********`` if they ever
end up in a log line or traceback (threat model T-21, control C-30).
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="PS_", extra="ignore")

    env: Literal["dev", "test", "prod"] = "dev"
    database_url: SecretStr = SecretStr("sqlite:///./promptshield.db")

    # JWT (C-01, C-02)
    jwt_secret: SecretStr
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_issuer: str = "promptshield"
    jwt_audience: str = "promptshield-api"
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_ttl_days: int = Field(default=7, ge=1, le=30)

    # Browser / cookies (C-06, C-38)
    allowed_origins: list[str] = ["http://localhost:5173"]
    cookie_secure: bool = True
    refresh_cookie_name: str = "ps_refresh"
    csrf_header_name: str = "X-Requested-By"
    csrf_header_value: str = "promptshield-dashboard"

    # Brute-force protection (T-03, C-05, C-10)
    login_rate_limit: str = "5/minute"
    rate_limit_enabled: bool = True
    max_failed_logins: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)

    expose_docs: bool = True

    # Prompt-injection guard (Week 3)
    injection_classifier: Literal["none", "protectai-deberta-v3"] = "none"
    guard_rule_timeout_ms: int = Field(default=50, ge=5, le=1000)

    @field_validator("jwt_secret")
    @classmethod
    def _secret_is_strong(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("PS_JWT_SECRET must be at least 32 characters (256 bits)")
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()

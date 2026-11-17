"""Rate limiting (C-10). Uses in-memory storage in dev; point at Redis in prod."""

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import get_settings

limiter = Limiter(
    key_func=get_remote_address,
    enabled=get_settings().rate_limit_enabled,
    storage_uri="memory://",
)

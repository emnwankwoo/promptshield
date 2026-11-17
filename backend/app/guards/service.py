"""Builds the process-wide guard from settings."""

from functools import lru_cache

from app.config import get_settings
from app.guards.classifier import get_classifier
from app.guards.injection import InjectionGuard


@lru_cache
def get_guard() -> InjectionGuard:
    s = get_settings()
    classifier = get_classifier() if s.injection_classifier != "none" else None
    return InjectionGuard(classifier=classifier, rule_timeout_ms=s.guard_rule_timeout_ms)

"""PII and secret redaction with Microsoft Presidio (OWASP LLM02, threat model C-28/C-29).

Before a prompt leaves for the LLM provider, personal data is swapped for typed
placeholders:

    "Email jane@acme.com about card 4111 1111 1111 1111"
        -> "Email <EMAIL_ADDRESS_1> about card <CREDIT_CARD_1>"

The same value always gets the same placeholder within a request, so the model
can still reason about it ("send it to <EMAIL_ADDRESS_1>"). The mapping lives only
in memory for that one request (the ``PlaceholderVault``). It is never logged or
stored, and it lets PromptShield put the user's own values back into the answer.

Detection layers:
* Presidio's built-in pattern recognizers (checksums for cards/IBANs, phone parsing).
* Custom recognizers for credentials people paste into chats (API keys, tokens,
  private keys). Leaking a secret to a third-party provider is as bad as leaking PII.
* Optional spaCy NER model for names and places, if one is installed.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

import spacy
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import SpacyNlpEngine
from spacy.language import Language
from spacy.tokens import Doc

from app.config import get_settings

logger = logging.getLogger("promptshield.guards")

# Entity types an admin may choose from. Names/places need a NER model.
PATTERN_ENTITIES = (
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "US_ITIN",
    "US_PASSPORT",
    "US_BANK_NUMBER",
    "IBAN_CODE",
    "IP_ADDRESS",
    "MAC_ADDRESS",
    "CRYPTO",
    "SECRET",
)
NER_ENTITIES = ("PERSON", "LOCATION")
SUPPORTED_ENTITIES = PATTERN_ENTITIES + NER_ENTITIES

# Credentials commonly pasted into prompts. Bounded quantifiers keep matching linear.
_SECRET_PATTERNS = [
    Pattern("openai_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}", 0.95),
    Pattern("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,200}", 0.95),
    Pattern("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0.95),
    Pattern(
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
        0.95,
    ),
    Pattern("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,200}", 0.95),
    Pattern("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", 0.95),
    Pattern("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,200}\b", 0.95),
    Pattern(
        "jwt", r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,2000}", 0.9
    ),
    Pattern(
        "private_key",
        r"-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY-----[A-Za-z0-9+/=\s]{20,10000}?-----END (?:[A-Z]{2,10} )?PRIVATE KEY-----",
        0.99,
    ),
]


@Language.component("ps_lowercase_lemma")
def _lowercase_lemma(doc: Doc) -> Doc:
    """Presidio raises a match's score when context words ("ssn", "passport", "account")
    are nearby, comparing them against token lemmas. A blank pipeline has no
    lemmatizer, so every lemma is empty and the boost never fires. Lowercased text
    is a good-enough lemma for that lookup."""
    for token in doc:
        token.lemma_ = token.lower_
    return doc


class _PinnedSpacyEngine(SpacyNlpEngine):
    """Presidio's default engine downloads missing models at runtime and exits the
    process if that fails. This one only uses a blank pipeline or an installed model."""

    def __init__(self, model: str) -> None:
        super().__init__(models=[{"lang_code": "en", "model_name": model}])
        self._model = model

    def load(self) -> None:
        if self._model == "blank":
            blank = spacy.blank("en")
            blank.add_pipe("ps_lowercase_lemma")
            self.nlp = {"en": blank}  # type: ignore[assignment]
            return
        if not spacy.util.is_package(self._model):
            raise RuntimeError(f"spaCy model {self._model!r} is not installed")
        self.nlp = {"en": spacy.load(self._model)}  # type: ignore[assignment]


@dataclass(frozen=True)
class Detection:
    entity_type: str
    start: int
    end: int
    score: float


@dataclass
class PlaceholderVault:
    """Per-request, in-memory map between real values and placeholders. Never persisted."""

    _by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    _by_placeholder: dict[str, str] = field(default_factory=dict)
    _counts: Counter[str] = field(default_factory=Counter)

    def placeholder_for(self, entity_type: str, value: str) -> str:
        key = (entity_type, value)
        if key not in self._by_value:
            self._counts[entity_type] += 1
            ph = f"<{entity_type}_{self._counts[entity_type]}>"
            self._by_value[key] = ph
            self._by_placeholder[ph] = value
        return self._by_value[key]

    def restore(self, text: str) -> str:
        for ph, value in self._by_placeholder.items():
            text = text.replace(ph, value)
        return text

    @property
    def entity_counts(self) -> dict[str, int]:
        return dict(self._counts)

    def __len__(self) -> int:
        return len(self._by_placeholder)


def _resolve_overlaps(found: Iterable[Detection]) -> list[Detection]:
    """Keep the strongest, then longest, non-overlapping detections."""
    chosen: list[Detection] = []
    for d in sorted(found, key=lambda d: (-d.score, -(d.end - d.start), d.start)):
        if all(d.end <= c.start or d.start >= c.end for c in chosen):
            chosen.append(d)
    return sorted(chosen, key=lambda d: d.start)


class PiiRedactor:
    def __init__(self, nlp_model: str = "blank") -> None:
        nlp = _PinnedSpacyEngine(nlp_model)
        nlp.load()
        self._ner = nlp_model != "blank"
        self._engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
        self._engine.registry.add_recognizer(
            PatternRecognizer(
                supported_entity="SECRET", patterns=_SECRET_PATTERNS, name="SecretRecognizer"
            )
        )

    @property
    def available_entities(self) -> tuple[str, ...]:
        return SUPPORTED_ENTITIES if self._ner else PATTERN_ENTITIES

    def detect(self, text: str, entities: Sequence[str], threshold: float) -> list[Detection]:
        wanted = [e for e in entities if e in self.available_entities]
        if not text or not wanted:
            return []
        raw: list[RecognizerResult] = self._engine.analyze(
            text=text, language="en", entities=wanted, score_threshold=threshold
        )
        return _resolve_overlaps(
            Detection(r.entity_type, r.start, r.end, float(r.score)) for r in raw
        )

    def redact(
        self, text: str, entities: Sequence[str], threshold: float, vault: PlaceholderVault
    ) -> str:
        """Reversible: numbered placeholders, originals kept in the request's vault."""
        out, last = [], 0
        for d in self.detect(text, entities, threshold):
            out.append(text[last : d.start])
            out.append(vault.placeholder_for(d.entity_type, text[d.start : d.end]))
            last = d.end
        out.append(text[last:])
        return "".join(out)

    def mask(
        self, text: str, entities: Sequence[str], threshold: float
    ) -> tuple[str, dict[str, int]]:
        """Irreversible: for PII the model produced. Labels can't collide with placeholders."""
        out, last, counts = [], 0, Counter[str]()
        for d in self.detect(text, entities, threshold):
            out.append(text[last : d.start])
            out.append(f"[REDACTED:{d.entity_type}]")
            counts[d.entity_type] += 1
            last = d.end
        out.append(text[last:])
        return "".join(out), dict(counts)


@lru_cache
def get_pii_redactor() -> PiiRedactor:
    settings = get_settings()
    model = settings.pii_nlp_model
    try:
        return PiiRedactor(model)
    except Exception:
        if settings.env == "prod":
            # Production asked for name/place detection: refuse to start without it
            # rather than silently sending names to the provider (fail closed).
            raise
        # Dev/test: patterns (emails, cards, keys...) still work; names/places don't.
        logger.exception("spaCy model %r unavailable; PII detection uses patterns only", model)
        return PiiRedactor("blank")

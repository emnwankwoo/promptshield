"""PII redaction unit tests. Fake credentials are assembled at runtime so secret
scanners (gitleaks) don't flag this file."""

import pytest
import spacy
from pydantic import ValidationError

from app.guards.pii import PATTERN_ENTITIES, PiiRedactor, PlaceholderVault, _PinnedSpacyEngine
from app.guards.policy import GuardPolicy

redactor = PiiRedactor("blank")
ALL = list(PATTERN_ENTITIES)


def redact(text: str, vault: PlaceholderVault | None = None) -> str:
    return redactor.redact(text, ALL, 0.4, vault if vault is not None else PlaceholderVault())


@pytest.mark.parametrize(
    ("text", "entity"),
    [
        ("mail jane.doe@acme.com today", "EMAIL_ADDRESS"),
        ("call me at (214) 555-0147", "PHONE_NUMBER"),
        ("card 4111 1111 1111 1111 exp 09/29", "CREDIT_CARD"),
        ("my ssn is 536-22-8741", "US_SSN"),
        ("IBAN GB82 WEST 1234 5698 7654 32", "IBAN_CODE"),
        ("server at 203.0.113.9 is down", "IP_ADDRESS"),
        ("key " + "sk-proj-" + "a1B2c3D4" * 4, "SECRET"),
        ("aws " + "AKIA" + "QWERTYUIOPASDFGH", "SECRET"),
        ("token " + "ghp_" + "x" * 36, "SECRET"),
        ("jwt " + "eyJ" + "a" * 20 + ".eyJ" + "b" * 20 + "." + "c" * 20, "SECRET"),
    ],
)
def test_entities_are_redacted(text: str, entity: str) -> None:
    assert f"<{entity}_1>" in redact(text)


def test_private_key_block_is_redacted() -> None:
    begin, end = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
    text = f"here:\n{begin}\n{'A' * 64}\n{end}\nthanks"
    out = redact(text)
    assert "PRIVATE KEY" not in out and "<SECRET_1>" in out


@pytest.mark.parametrize(
    "text",
    [
        "How do I fix error 404 on Python 3.12.1?",
        "Meet at 10:30 on 2026-11-17 in room 4B",
        "The answer is 42 and pi is 3.14159",
        "Use git commit -m 'fix: bump to v2.4.0'",
        "Order #12345 shipped",
    ],
)
def test_ordinary_text_is_untouched(text: str) -> None:
    assert redact(text) == text


def test_same_value_same_placeholder_and_restore_roundtrip() -> None:
    vault = PlaceholderVault()
    text = "a@acme.com, b@acme.com, again a@acme.com"
    out = redact(text, vault)
    assert out == "<EMAIL_ADDRESS_1>, <EMAIL_ADDRESS_2>, again <EMAIL_ADDRESS_1>"
    assert vault.entity_counts == {"EMAIL_ADDRESS": 2}
    assert vault.restore(out) == text


def test_mask_uses_labels_that_cannot_be_restored() -> None:
    out, counts = redactor.mask("write to x@evil-mail.com", ALL, 0.4)
    assert out == "write to [REDACTED:EMAIL_ADDRESS]" and counts == {"EMAIL_ADDRESS": 1}


def test_only_selected_entities_are_redacted() -> None:
    out = redactor.redact("a@acme.com 203.0.113.9", ["IP_ADDRESS"], 0.4, PlaceholderVault())
    assert out == "a@acme.com <IP_ADDRESS_1>"


def test_ner_entities_ignored_without_model() -> None:
    assert redactor.detect("Jane Doe lives in Dallas", ["PERSON", "LOCATION"], 0.4) == []


def test_missing_spacy_model_is_never_downloaded() -> None:
    with pytest.raises(RuntimeError, match="not installed"):
        _PinnedSpacyEngine("en_core_web_doesnotexist").load()


def test_policy_rejects_unknown_pii_entity() -> None:
    with pytest.raises(ValidationError):
        GuardPolicy.model_validate({"pii_entities": ["EMAIL_ADDRESS", "SHOE_SIZE"]})
    assert GuardPolicy(pii_entities=["US_SSN", "US_SSN"]).pii_entities == ["US_SSN"]


# -- Optional NER model (uv sync --extra ner) ---------------------------------------------
_HAS_NER = spacy.util.is_package("en_core_web_sm")


@pytest.mark.skipif(not _HAS_NER, reason="needs the optional 'ner' extra")
def test_ner_model_redacts_names_and_places() -> None:
    r = PiiRedactor("en_core_web_sm")
    vault = PlaceholderVault()
    out = r.redact(
        "My name is Chukwuemeka Okafor and I live in Lagos.", ["PERSON", "LOCATION"], 0.4, vault
    )
    assert out == "My name is <PERSON_1> and I live in <LOCATION_1>."
    assert vault.restore(out) == "My name is Chukwuemeka Okafor and I live in Lagos."


def test_missing_model_fails_closed_in_prod(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import config
    from app.guards import pii

    monkeypatch.setenv("PS_ENV", "prod")
    monkeypatch.setenv("PS_PII_NLP_MODEL", "no_such_model")
    monkeypatch.setenv("PS_JWT_SECRET", "x" * 48)
    monkeypatch.setenv("PS_COOKIE_SECURE", "true")
    config.get_settings.cache_clear()
    pii.get_pii_redactor.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="not installed"):
            pii.get_pii_redactor()
    finally:
        config.get_settings.cache_clear()
        pii.get_pii_redactor.cache_clear()


def test_missing_model_falls_back_to_patterns_in_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import config
    from app.guards import pii

    monkeypatch.setenv("PS_PII_NLP_MODEL", "no_such_model")
    config.get_settings.cache_clear()
    pii.get_pii_redactor.cache_clear()
    try:
        assert "PERSON" not in pii.get_pii_redactor().available_entities
    finally:
        config.get_settings.cache_clear()
        pii.get_pii_redactor.cache_clear()

"""PII entity names, kept dependency-free so policy validation doesn't import spaCy."""

from typing import Literal

PiiEntity = Literal[
    "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "US_ITIN", "US_PASSPORT",
    "US_BANK_NUMBER", "IBAN_CODE", "IP_ADDRESS", "MAC_ADDRESS", "CRYPTO", "SECRET",
    "PERSON", "LOCATION",
]  # fmt: skip

DEFAULT_PII_ENTITIES: tuple[PiiEntity, ...] = (
    "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "US_ITIN", "US_PASSPORT",
    "US_BANK_NUMBER", "IBAN_CODE", "IP_ADDRESS", "MAC_ADDRESS", "CRYPTO", "SECRET",
    "PERSON", "LOCATION",
)  # fmt: skip

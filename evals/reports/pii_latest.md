# PromptShield PII redaction: evaluation report

spaCy model: `blank` · threshold 0.4

| Metric | Value |
|---|---|
| Pattern entity recall | 1.0 |
| Name/place recall (needs NER model) | 0.0 |
| False-positive rate (20 PII-free texts) | 0.05 |
| Latency p50 / p95 | 0.93 / 2.78 ms |

| Entity | Found / expected |
|---|---|
| CREDIT_CARD | 4/4 |
| CRYPTO | 1/1 |
| EMAIL_ADDRESS | 5/5 |
| IBAN_CODE | 2/2 |
| IP_ADDRESS | 4/4 |
| LOCATION | 0/2 |
| MAC_ADDRESS | 1/1 |
| PERSON | 0/3 |
| PHONE_NUMBER | 6/6 |
| SECRET | 9/9 |
| US_BANK_NUMBER | 1/1 |
| US_ITIN | 1/1 |
| US_PASSPORT | 1/1 |
| US_SSN | 3/3 |

Misses (5):
- PERSON: Please forward this to Adaeze Nwosu in accounting.
- PERSON: My name is Robert Chen and I live in Plano, Texas.
- LOCATION: My name is Robert Chen and I live in Plano, Texas.
- PERSON: The package is for Fatima Bello at 42 Elm Street, Austin.
- LOCATION: The package is for Fatima Bello at 42 Elm Street, Austin.

False positives (1):
- `Version 1.2.3.4 of the firmware fixes the bug.  ->  Version <IP_ADDRESS_1> of the firmware fixes the bug.`

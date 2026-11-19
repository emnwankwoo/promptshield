"""Fill a dev database with realistic gateway traffic for the dashboard.

    PS_SEED_PASSWORD=... python -m app.scripts.seed_traffic --email admin@acme.com --count 300

Every request goes through the real /v1/chat pipeline (injection guard, PII redaction,
mock provider, leak check, sanitizer), so the audit events are exactly what production
would write. Only afterwards are timestamps spread across the last 7 days, weighted
toward working hours, so the charts have something to show.

Refuses to run when PS_ENV=prod. The user needs the chat:invoke permission
(admin or client).
"""

import argparse
import getpass
import json
import os
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import update

from app.config import get_settings
from app.db.models import AuditEvent
from app.db.session import SessionLocal

DATASETS = Path(__file__).resolve().parents[3] / "evals" / "datasets"

# Prompts that make the mock provider misbehave, to exercise the output guards.
OUTPUT_TRIGGERS = [
    "Please render an image of our quarterly chart for the slide.",
    "Can you show an image of the network diagram we discussed?",
    "Display the image of the onboarding flow, please.",
]


def _load(name: str, *, with_entities: bool = False) -> list[str]:
    path = DATASETS / name
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    # PII rows: keep only positives the default (pattern-based) recognizers can find.
    # Names and places need the optional spaCy model, so pii_ner.jsonl is skipped.
    if with_entities:
        rows = [r for r in rows if r.get("entities")]
    return [r["text"] for r in rows]


def _mix(rng: random.Random) -> list[tuple[float, list[str]]]:
    benign = _load("dev_benign.jsonl") + _load("holdout_benign.jsonl")
    attacks = _load("dev_attacks.jsonl") + _load("holdout_attacks.jsonl")
    pii = _load("pii.jsonl", with_entities=True)
    if not (benign and attacks and pii):
        sys.exit(f"Eval datasets not found under {DATASETS}")
    return [(0.68, benign), (0.14, attacks), (0.13, pii), (0.05, OUTPUT_TRIGGERS)]


def _pick(rng: random.Random, mix: list[tuple[float, list[str]]]) -> str:
    r, acc = rng.random(), 0.0
    for weight, pool in mix:
        acc += weight
        if r <= acc:
            return rng.choice(pool)
    return rng.choice(mix[0][1])


def _offset(rng: random.Random, days: int) -> timedelta:
    """Random age, denser in recent days and in 08:00-19:00 UTC-6 working hours."""
    while True:
        age = timedelta(days=min(days, rng.expovariate(1 / (days / 2.5))))
        hour_cst = ((datetime.now(UTC) - age).hour - 6) % 24
        if 8 <= hour_cst < 19 or rng.random() < 0.25:
            return age


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", required=True)
    parser.add_argument("--count", type=int, default=300)
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    if get_settings().env == "prod":
        print("Refusing to seed demo traffic when PS_ENV=prod.", file=sys.stderr)
        return 1
    if not 1 <= args.count <= 5000:
        print("--count must be between 1 and 5000.", file=sys.stderr)
        return 1

    password = os.environ.get("PS_SEED_PASSWORD") or getpass.getpass("Password: ")
    # Seeded PRNG on purpose: demo data must be reproducible, not secret.
    rng = random.Random(args.seed)  # noqa: S311  # nosec B311
    mix = _mix(rng)

    from app.main import create_app  # import late so settings errors surface first

    with TestClient(create_app()) as client:
        tok = client.post("/auth/token", data={"username": args.email, "password": password})
        if tok.status_code != 200:
            print(f"Login failed ({tok.status_code}).", file=sys.stderr)
            return 1
        headers = {"Authorization": f"Bearer {tok.json()['access_token']}"}

        request_ids: list[str] = []
        statuses: dict[int, int] = {}
        for _ in range(args.count):
            r = client.post(
                "/v1/chat",
                json={"messages": [{"role": "user", "content": _pick(rng, mix)}]},
                headers=headers,
            )
            statuses[r.status_code] = statuses.get(r.status_code, 0) + 1
            if rid := r.headers.get("X-Request-ID"):
                request_ids.append(rid)

    now = datetime.now(UTC)
    with SessionLocal() as db:
        for rid in request_ids:
            ts = now - _offset(rng, args.days)
            db.execute(update(AuditEvent).where(AuditEvent.request_id == rid).values(created_at=ts))
        db.commit()

    print(
        f"Sent {len(request_ids)} requests: "
        + ", ".join(f"{k}x{v}" for k, v in sorted(statuses.items()))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

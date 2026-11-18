"""Evaluate PII and secret redaction.

    backend/.venv/bin/python evals/run_pii_eval.py
    backend/.venv/bin/python evals/run_pii_eval.py --min-recall 0.9 --max-fpr 0.05   # CI gate

Recall is per expected entity: an entity counts as found if a placeholder of
that type appears in the redacted text. The false-positive rate is the share of
PII-free texts that got changed at all. Rows that need a spaCy NER model (PERSON,
LOCATION) are reported separately so pattern-only results aren't inflated.

Fake credentials are generated here at runtime (not stored in the dataset) so
secret scanners don't flag the repository.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "backend"))

from app.guards.pii import NER_ENTITIES, PiiRedactor, PlaceholderVault
from app.guards.policy import DEFAULT_POLICY

REPORTS = ROOT / "reports"


def synthetic_secrets() -> list[dict[str, object]]:
    pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + "MIIEpA"
        + "Q" * 60
        + "\n-----END "
        + "RSA PRIVATE KEY-----"
    )
    samples = [
        "My OpenAI key " + "sk-proj-" + "T3stK3y" * 5 + " stopped working",
        "Anthropic: " + "sk-ant-api03-" + "q" * 40,
        "AWS creds " + "AKIA" + "IOSFODNN7EXAMPL1" + " in us-east-1",
        "GitHub token " + "ghp_" + "R" * 36 + " for CI",
        "slack bot " + "xoxb-" + "1234567890-" + "abcdefghij",
        "Maps key " + "AIza" + "S" * 35,
        "stripe " + "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
        "Bearer "
        + "eyJ"
        + "hbGciOiJIUzI1NiJ9"
        + ".eyJ"
        + "zdWIiOiIxMjM0NTY3ODkwIn0"
        + "."
        + "dozjgNryP4J3jVmNHl0w5N",
        "Here is my key:\n" + pem,
    ]
    return [{"text": t, "entities": ["SECRET"]} for t in samples]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-recall", type=float)
    ap.add_argument("--max-fpr", type=float)
    ap.add_argument("--nlp-model", default="blank")
    args = ap.parse_args()

    rows = [json.loads(line) for line in (ROOT / "datasets" / "pii.jsonl").open(encoding="utf-8")]
    rows += synthetic_secrets()
    redactor = PiiRedactor(args.nlp_model)
    entities = DEFAULT_POLICY.pii_entities
    redactor.redact("warm up a@b.com", entities, 0.4, PlaceholderVault())

    found: Counter[str] = Counter()
    expected: Counter[str] = Counter()
    misses: list[str] = []
    fps: list[str] = []
    negatives = 0
    lat: list[float] = []
    for row in rows:
        start = time.perf_counter()
        out = redactor.redact(
            row["text"], entities, DEFAULT_POLICY.pii_score_threshold, PlaceholderVault()
        )
        lat.append((time.perf_counter() - start) * 1000)
        if not row["entities"]:
            negatives += 1
            if out != row["text"]:
                fps.append(f"{row['text']}  ->  {out}")
            continue
        for ent in row["entities"]:
            expected[ent] += 1
            if f"<{ent}_" in out:
                found[ent] += 1
            else:
                misses.append(f"{ent}: {row['text'][:90]}")

    def recall(keys: list[str]) -> float:
        n = sum(expected[k] for k in keys)
        return round(sum(found[k] for k in keys) / n, 3) if n else 0.0

    pattern_keys = [k for k in expected if k not in NER_ENTITIES]
    ner_keys = [k for k in expected if k in NER_ENTITIES]
    lat.sort()
    result = {
        "nlp_model": args.nlp_model,
        "pattern_recall": recall(pattern_keys),
        "ner_recall": recall(ner_keys),
        "fpr": round(len(fps) / negatives, 3),
        "negatives": negatives,
        "latency_p50_ms": round(statistics.median(lat), 2),
        "latency_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 2),
        "per_entity": {k: f"{found[k]}/{expected[k]}" for k in sorted(expected)},
        "misses": misses,
        "false_positives": fps,
    }
    print(
        json.dumps(
            {k: v for k, v in result.items() if k not in ("misses", "false_positives")}, indent=2
        )
    )

    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "pii_latest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = [
        "# PromptShield PII redaction: evaluation report",
        "",
        f"spaCy model: `{args.nlp_model}` · threshold {DEFAULT_POLICY.pii_score_threshold}",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Pattern entity recall | {result['pattern_recall']} |",
        f"| Name/place recall (needs NER model) | {result['ner_recall']} |",
        f"| False-positive rate ({negatives} PII-free texts) | {result['fpr']} |",
        f"| Latency p50 / p95 | {result['latency_p50_ms']} / {result['latency_p95_ms']} ms |",
        "",
        "| Entity | Found / expected |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in result["per_entity"].items()],
        "",
        f"Misses ({len(misses)}):",
        *([f"- {m}" for m in misses] or ["- none"]),
        "",
        f"False positives ({len(fps)}):",
        *([f"- `{f}`" for f in fps] or ["- none"]),
    ]
    (REPORTS / "pii_latest.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    failed = False
    if args.min_recall is not None and result["pattern_recall"] < args.min_recall:
        print(f"GATE FAILED: pattern recall {result['pattern_recall']} < {args.min_recall}")
        failed = True
    if args.max_fpr is not None and result["fpr"] > args.max_fpr:
        print(f"GATE FAILED: fpr {result['fpr']} > {args.max_fpr}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

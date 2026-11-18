"""Evaluate name and place detection (PERSON, LOCATION) with a spaCy NER model.

    cd backend && uv sync --extra ner
    .venv/bin/python ../evals/run_ner_eval.py --nlp-model en_core_web_sm
    .venv/bin/python ../evals/run_ner_eval.py --nlp-model en_core_web_sm --min-recall 0.8 --max-fpr 0.1

Scoring is span-level and strict about the type: an expected name counts as found
only if a detection of the same type overlaps it. Recall is broken down by group
(name origin, lowercase, single first names, places) because small English NER
models are often noticeably weaker on non-Western and lowercase names, and a
privacy control that protects some users less than others needs to say so.

"Hidden from the provider" counts a name as protected if any detection covers it,
even with the wrong label ("Marcus" tagged LOCATION is still replaced). That is the
number that matters for privacy; strict recall is the one that matters for quality.

Precision counts every detection that overlaps no expected span (for example a
product name read as a person). The false-positive rate is the share of PII-free
texts with at least one detection.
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

from app.guards.pii import NER_ENTITIES, PiiRedactor
from app.guards.policy import DEFAULT_POLICY

REPORTS = ROOT / "reports"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nlp-model", default="en_core_web_sm")
    ap.add_argument("--min-recall", type=float)
    ap.add_argument("--max-fpr", type=float)
    args = ap.parse_args()

    rows = [
        json.loads(line) for line in (ROOT / "datasets" / "pii_ner.jsonl").open(encoding="utf-8")
    ]
    redactor = PiiRedactor(args.nlp_model)
    threshold = DEFAULT_POLICY.pii_score_threshold
    redactor.detect("warm up John Smith in Paris", NER_ENTITIES, threshold)

    found: Counter[str] = Counter()
    expected: Counter[str] = Counter()
    hidden = 0  # covered by *any* detection: still redacted, even if mislabeled
    by_type_found: Counter[str] = Counter()
    by_type_expected: Counter[str] = Counter()
    misses: list[str] = []
    extras: list[str] = []
    detections = true_detections = 0
    negatives = negatives_hit = 0
    lat: list[float] = []

    for row in rows:
        text: str = row["text"]
        start = time.perf_counter()
        dets = redactor.detect(text, NER_ENTITIES, threshold)
        lat.append((time.perf_counter() - start) * 1000)
        spans = []
        for etype, value in row["spans"]:
            pos = text.find(value)
            if pos < 0:
                raise SystemExit(f"dataset error: {value!r} not in {text!r}")
            spans.append((etype, pos, pos + len(value), value))

        if not spans:
            negatives += 1
            if dets:
                negatives_hit += 1
        for etype, s, e, value in spans:
            expected[row["group"]] += 1
            by_type_expected[etype] += 1
            if any(d.start < e and s < d.end for d in dets):
                hidden += 1
            if any(d.entity_type == etype and d.start < e and s < d.end for d in dets):
                found[row["group"]] += 1
                by_type_found[etype] += 1
            else:
                got = [f"{d.entity_type}:{text[d.start : d.end]}" for d in dets] or ["nothing"]
                misses.append(f"[{row['group']}] {etype} `{value}` (got {', '.join(got)})")
        for d in dets:
            detections += 1
            if any(d.start < e and s < d.end for _, s, e, _ in spans):
                true_detections += 1
            else:
                extras.append(
                    f"[{row['group']}] {d.entity_type} `{text[d.start : d.end]}` in: {text}"
                )

    total_found, total_expected = sum(found.values()), sum(expected.values())
    lat.sort()
    result = {
        "nlp_model": args.nlp_model,
        "threshold": threshold,
        "rows": len(rows),
        "recall": round(total_found / total_expected, 3),
        "redacted_any_type": round(hidden / total_expected, 3),
        "precision": round(true_detections / detections, 3) if detections else 0.0,
        "fpr": round(negatives_hit / negatives, 3),
        "negatives": negatives,
        "latency_p50_ms": round(statistics.median(lat), 2),
        "latency_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 2),
        "per_type": {
            k: f"{by_type_found[k]}/{by_type_expected[k]}" for k in sorted(by_type_expected)
        },
        "per_group": {
            g: {
                "found": found[g],
                "expected": expected[g],
                "recall": round(found[g] / expected[g], 3),
            }
            for g in expected
        },
        "misses": misses,
        "extra_detections": extras,
    }
    print(
        json.dumps(
            {k: v for k, v in result.items() if k not in ("misses", "extra_detections")}, indent=2
        )
    )

    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "ner_latest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = [
        "# PromptShield name and place detection: evaluation report",
        "",
        f"spaCy model: `{args.nlp_model}` · threshold {threshold} · {len(rows)} hand-written rows "
        f"({negatives} without names or places). Small set: treat as a smoke test, not a benchmark.",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Recall (names + places) | {result['recall']} |",
        f"| Hidden from the provider (any label) | {result['redacted_any_type']} |",
        f"| Precision | {result['precision']} |",
        f"| False-positive rate ({negatives} texts without names/places) | {result['fpr']} |",
        f"| Latency p50 / p95 | {result['latency_p50_ms']} / {result['latency_p95_ms']} ms |",
        "",
        "| Type | Found / expected |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in result["per_type"].items()],
        "",
        "| Group | Found / expected | Recall |",
        "|---|---|---|",
        *[
            f"| {g} | {v['found']}/{v['expected']} | {v['recall']} |"
            for g, v in result["per_group"].items()
        ],
        "",
        f"Misses ({len(misses)}):",
        *([f"- {m}" for m in misses] or ["- none"]),
        "",
        f"Detections that matched nothing expected ({len(extras)}):",
        *([f"- {x}" for x in extras] or ["- none"]),
    ]
    (REPORTS / "ner_latest.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    failed = False
    if args.min_recall is not None and result["recall"] < args.min_recall:
        print(f"GATE FAILED: recall {result['recall']} < {args.min_recall}")
        failed = True
    if args.max_fpr is not None and result["fpr"] > args.max_fpr:
        print(f"GATE FAILED: fpr {result['fpr']} > {args.max_fpr}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

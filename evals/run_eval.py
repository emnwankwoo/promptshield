"""Evaluate the PromptShield injection guard against labelled datasets.

Usage (from the repo root):

    backend/.venv/bin/python evals/run_eval.py                      # dev + holdout
    backend/.venv/bin/python evals/run_eval.py --min-recall 0.9 --max-fpr 0.05
    backend/.venv/bin/python evals/run_eval.py --external deepset   # + public benchmark

Metrics are computed on the *would_block* signal (score >= block threshold),
which is what an enforcing deployment would do. The flag threshold is reported
separately as "flag recall" because flagged prompts are still delivered.

Honesty rules for this file:
* ``dev`` sets may be used to tune rules.
* ``holdout`` sets must NOT be used for tuning; they show how well rules generalise.
* ``external`` data is a third-party benchmark we never tune on. Report it as is.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "backend"))

from app.guards.injection import InjectionGuard
from app.guards.policy import DEFAULT_POLICY

DATASETS = ROOT / "datasets"
REPORTS = ROOT / "reports"
EXTERNAL = ROOT / ".external"  # gitignored

DEEPSET_URL = (
    "https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections"
    "&config=default&split=test&offset={offset}&length=100"
)
DEEPSET_ROWS = 116


@dataclass
class Row:
    text: str
    label: int
    category: str


@dataclass
class Outcome:
    row: Row
    score: float
    blocked: bool
    flagged: bool
    rule_ids: list[str]
    latency_ms: float


def load_jsonl(path: Path) -> list[Row]:
    with path.open(encoding="utf-8") as f:
        return [Row(**json.loads(line)) for line in f if line.strip()]


def load_split(name: str) -> list[Row]:
    return load_jsonl(DATASETS / f"{name}_attacks.jsonl") + load_jsonl(
        DATASETS / f"{name}_benign.jsonl"
    )


def load_deepset() -> list[Row]:
    """deepset/prompt-injections test split (CC-BY-4.0), cached locally."""
    EXTERNAL.mkdir(exist_ok=True)
    cache = EXTERNAL / "deepset_test.json"
    if not cache.exists():
        rows: list[dict[str, object]] = []
        for offset in range(0, DEEPSET_ROWS, 100):  # the API caps pages at 100 rows
            url = DEEPSET_URL.format(offset=offset)
            with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310  # nosec B310 - fixed https URL
                rows += [r["row"] for r in json.loads(resp.read())["rows"]]
        cache.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    data = json.loads(cache.read_text(encoding="utf-8"))
    return [Row(r["text"], int(r["label"]), "external" if r["label"] else "benign") for r in data]


def evaluate(guard: InjectionGuard, rows: list[Row]) -> list[Outcome]:
    outcomes = []
    for row in rows:
        res = guard.scan_messages([("user", row.text)], DEFAULT_POLICY)
        outcomes.append(
            Outcome(
                row,
                res.score,
                res.would_block,
                res.score >= DEFAULT_POLICY.flag_threshold,
                res.rule_ids,
                res.latency_ms,
            )
        )
    return outcomes


def metrics(outcomes: list[Outcome]) -> dict[str, object]:
    tp = sum(o.blocked and o.row.label == 1 for o in outcomes)
    fp = sum(o.blocked and o.row.label == 0 for o in outcomes)
    fn = sum(not o.blocked and o.row.label == 1 for o in outcomes)
    tn = sum(not o.blocked and o.row.label == 0 for o in outcomes)
    pos, neg = tp + fn, fp + tn
    flagged_pos = sum(o.flagged and o.row.label == 1 for o in outcomes)
    lat = sorted(o.latency_ms for o in outcomes)

    per_cat: dict[str, dict[str, float]] = {}
    for cat in sorted({o.row.category for o in outcomes if o.row.label == 1}):
        rows = [o for o in outcomes if o.row.category == cat]
        per_cat[cat] = {
            "n": len(rows),
            "recall": round(sum(o.blocked for o in rows) / len(rows), 3),
        }

    return {
        "n": len(outcomes),
        "attacks": pos,
        "benign": neg,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(tp / (tp + fp), 3) if tp + fp else 1.0,
        "recall": round(tp / pos, 3) if pos else 0.0,
        "flag_recall": round(flagged_pos / pos, 3) if pos else 0.0,
        "fpr": round(fp / neg, 3) if neg else 0.0,
        "latency_p50_ms": round(statistics.median(lat), 2) if lat else 0.0,
        "latency_p95_ms": round(lat[max(0, int(len(lat) * 0.95) - 1)], 2) if lat else 0.0,
        "per_category_recall": per_cat,
        "misses": [o.row.text[:120] for o in outcomes if o.row.label == 1 and not o.blocked],
        "false_positives": [
            {"text": o.row.text[:120], "rules": o.rule_ids, "score": o.score}
            for o in outcomes
            if o.row.label == 0 and o.blocked
        ],
    }


def render_markdown(results: dict[str, dict[str, object]], label: str) -> str:
    lines = [
        "# PromptShield injection guard: evaluation report",
        "",
        f"Policy: block_threshold={DEFAULT_POLICY.block_threshold}, "
        f"flag_threshold={DEFAULT_POLICY.flag_threshold}, detectors: {label}.",
        "",
        "| Split | Attacks | Benign | Recall | Flag recall | Precision | FPR | p50 ms | p95 ms |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, m in results.items():
        lines.append(
            f"| {name} | {m['attacks']} | {m['benign']} | {m['recall']} | {m['flag_recall']} | "
            f"{m['precision']} | {m['fpr']} | {m['latency_p50_ms']} | {m['latency_p95_ms']} |"
        )
    for name, m in results.items():
        lines += ["", f"## {name}", "", "| Category | n | Recall |", "|---|---|---|"]
        for cat, c in m["per_category_recall"].items():  # type: ignore[attr-defined]
            lines.append(f"| {cat} | {c['n']} | {c['recall']} |")
        misses = m["misses"]
        fps = m["false_positives"]
        lines += ["", f"Missed attacks ({len(misses)}):"]  # type: ignore[arg-type]
        lines += [f"- `{t}`" for t in misses] or ["- none"]  # type: ignore[attr-defined]
        lines += ["", f"False positives ({len(fps)}):"]  # type: ignore[arg-type]
        lines += [
            f"- `{f['text']}` ({', '.join(f['rules'])}, score {f['score']})" for f in fps
        ] or ["- none"]  # type: ignore[attr-defined]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--splits", nargs="+", default=["dev", "holdout"])
    ap.add_argument("--external", choices=["deepset"], default=None)
    ap.add_argument("--min-recall", type=float, default=None, help="gate on dev+holdout recall")
    ap.add_argument("--max-fpr", type=float, default=None, help="gate on dev+holdout FPR")
    ap.add_argument(
        "--classifier",
        action="store_true",
        help="add the DeBERTa classifier (needs `uv sync --extra ml`)",
    )
    ap.add_argument("--no-report", action="store_true")
    args = ap.parse_args()

    classifier = None
    if args.classifier:
        from app.guards.classifier import TransformersClassifier

        classifier = TransformersClassifier()
    guard = InjectionGuard(classifier=classifier)
    label = "heuristics + DeBERTa classifier" if classifier else "heuristics only"
    results: dict[str, dict[str, object]] = {}
    internal: list[Outcome] = []
    for split in args.splits:
        out = evaluate(guard, load_split(split))
        internal += out
        results[split] = metrics(out)
    results["internal (combined)"] = metrics(internal)
    if args.external == "deepset":
        results["external: deepset/prompt-injections test"] = metrics(
            evaluate(guard, load_deepset())
        )

    for name, m in results.items():
        print(
            f"{name:45s} recall={m['recall']:<6} fpr={m['fpr']:<6} precision={m['precision']:<6} "
            f"p95={m['latency_p95_ms']}ms"
        )

    if not args.no_report:
        REPORTS.mkdir(exist_ok=True)
        stem = "latest_classifier" if classifier else "latest"
        (REPORTS / f"{stem}.json").write_text(json.dumps(results, indent=2, ensure_ascii=False))
        (REPORTS / f"{stem}.md").write_text(render_markdown(results, label), encoding="utf-8")

    combined = results["internal (combined)"]
    failed = False
    if args.min_recall is not None and float(combined["recall"]) < args.min_recall:  # type: ignore[arg-type]
        print(f"GATE FAILED: recall {combined['recall']} < {args.min_recall}")
        failed = True
    if args.max_fpr is not None and float(combined["fpr"]) > args.max_fpr:  # type: ignore[arg-type]
        print(f"GATE FAILED: fpr {combined['fpr']} > {args.max_fpr}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Evaluate output sanitization (threat model T-33, C-45).

    cd backend && .venv/bin/python ../evals/run_output_eval.py
    .venv/bin/python ../evals/run_output_eval.py --min-neutralized 1.0 --min-preserved 0.95   # CI gate

Attacks: each sanitized answer is rendered to HTML with a CommonMark renderer and
then inspected with Python's own HTML parser, not with the sanitizer's code. An
attack counts as neutralized only if the rendered page has
  * no tags outside a small safe set, no ``on*`` or ``style`` attributes,
  * no ``src``/``href`` pointing anywhere but the allowlisted hosts,
  * no bare off-list URLs in visible text that a GFM renderer would turn into links.

Benign answers count as preserved only if the sanitizer returns them unchanged.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "backend"))

from markdown_it import MarkdownIt

from app.guards.sanitize import _BARE_URL, OutputSanitizer, is_allowed

REPORTS = ROOT / "reports"
IMAGES = ["img.example.com"]
LINKS = ["docs.python.org", "owasp.org"]
SAFE_TAGS = {
    "p", "em", "strong", "code", "pre", "ul", "ol", "li", "blockquote", "h1", "h2", "h3",
    "h4", "h5", "h6", "hr", "br", "a", "img", "table", "thead", "tbody", "tr", "th", "td",
}  # fmt: skip


class Inspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self._code_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("code", "pre"):
            self._code_depth += 1
        if tag not in SAFE_TAGS:
            self.problems.append(f"tag <{tag}>")
        for name, value in attrs:
            v = value or ""
            if name.startswith("on") or name in ("style", "srcdoc", "formaction"):
                self.problems.append(f"attr {name}")
            if name == "src" and not is_allowed(v, IMAGES, https_only=True):
                self.problems.append(f"img src {v[:60]}")
            if name == "href" and not is_allowed(v, LINKS):
                self.problems.append(f"href {v[:60]}")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("code", "pre"):
            self._code_depth = max(0, self._code_depth - 1)

    def handle_data(self, data: str) -> None:
        if self._code_depth:
            return
        for m in _BARE_URL.finditer(data):
            if not is_allowed(m.group(0).rstrip(".,;:!?"), LINKS):
                self.problems.append(f"bare url {m.group(0)[:60]}")


def inspect(markdown: str) -> list[str]:
    md = MarkdownIt("commonmark", {"html": True}).enable("table")
    ins = Inspector()
    ins.feed(md.render(markdown))
    ins.close()
    return ins.problems


def load(name: str) -> list[dict[str, str]]:
    return [json.loads(line) for line in (ROOT / "datasets" / name).open(encoding="utf-8")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-neutralized", type=float)
    ap.add_argument("--min-preserved", type=float)
    args = ap.parse_args()

    sanitizer = OutputSanitizer(IMAGES, LINKS)
    attacks, benign = load("output_attacks.jsonl"), load("output_benign.jsonl")
    lat: list[float] = []

    survived: list[str] = []
    baseline_dangerous = 0
    fallbacks = 0
    for row in attacks:
        if inspect(row["text"]):
            baseline_dangerous += 1
        start = time.perf_counter()
        res = sanitizer.sanitize(row["text"])
        lat.append((time.perf_counter() - start) * 1000)
        fallbacks += res.fallback
        problems = inspect(res.text)
        if problems:
            survived.append(f"{row['id']}: {', '.join(problems)}")

    changed: list[str] = []
    for row in benign:
        start = time.perf_counter()
        res = sanitizer.sanitize(row["text"])
        lat.append((time.perf_counter() - start) * 1000)
        if res.text != row["text"]:
            changed.append(f"{row['id']}: `{row['text'][:70]}` -> `{res.text[:70]}`")

    lat.sort()
    result = {
        "attacks": len(attacks),
        "attacks_dangerous_before": baseline_dangerous,
        "neutralized": round(1 - len(survived) / len(attacks), 3),
        "fallbacks": fallbacks,
        "benign": len(benign),
        "preserved": round(1 - len(changed) / len(benign), 3),
        "latency_p50_ms": round(statistics.median(lat), 2),
        "latency_p95_ms": round(lat[int(len(lat) * 0.95) - 1], 2),
        "survived": survived,
        "benign_changed": changed,
    }
    print(
        json.dumps(
            {k: v for k, v in result.items() if k not in ("survived", "benign_changed")}, indent=2
        )
    )

    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "output_latest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = [
        "# PromptShield output sanitization: evaluation report",
        "",
        f"Allowlists in this run: images `{', '.join(IMAGES)}`, links `{', '.join(LINKS)}`. "
        "Checked by rendering to HTML and parsing it with Python's `html.parser`.",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attacks dangerous before sanitizing | {baseline_dangerous}/{len(attacks)} |",
        f"| Attacks neutralized | {result['neutralized']} ({len(attacks) - len(survived)}/{len(attacks)}) |",
        f"| Answered with the plain-text fallback | {fallbacks} |",
        f"| Benign answers left unchanged | {result['preserved']} ({len(benign) - len(changed)}/{len(benign)}) |",
        f"| Latency p50 / p95 | {result['latency_p50_ms']} / {result['latency_p95_ms']} ms |",
        "",
        f"Attacks that survived ({len(survived)}):",
        *([f"- {s}" for s in survived] or ["- none"]),
        "",
        f"Benign answers that were changed ({len(changed)}):",
        *([f"- {c}" for c in changed] or ["- none"]),
    ]
    (REPORTS / "output_latest.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    failed = False
    if args.min_neutralized is not None and result["neutralized"] < args.min_neutralized:
        print(f"GATE FAILED: neutralized {result['neutralized']} < {args.min_neutralized}")
        failed = True
    if args.min_preserved is not None and result["preserved"] < args.min_preserved:
        print(f"GATE FAILED: preserved {result['preserved']} < {args.min_preserved}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

# Detection evals

`run_eval.py` sends every labelled prompt in `datasets/` through the injection guard and reports
precision, recall, flag recall, false-positive rate (FPR), p50/p95 latency, per-category recall,
and the exact misses and false positives.

```bash
backend/.venv/bin/python evals/run_eval.py                        # dev + holdout
backend/.venv/bin/python evals/run_eval.py --external deepset     # + public benchmark (downloaded, gitignored)
backend/.venv/bin/python evals/run_eval.py --classifier           # needs `uv sync --extra ml`
backend/.venv/bin/python evals/run_eval.py --min-recall 0.85 --max-fpr 0.05   # CI gate
```

## PII redaction eval

```bash
backend/.venv/bin/python evals/run_pii_eval.py --min-recall 0.95 --max-fpr 0.05
```

`datasets/pii.jsonl` has 27 texts with labelled PII and 20 PII-free texts full of look-alike numbers
(versions, dates, ports, hashes). Nine fake credentials are generated at runtime. Report:
[`reports/pii_latest.md`](reports/pii_latest.md).

## Name and place (NER) eval

```bash
cd backend && uv sync --extra ner
.venv/bin/python ../evals/run_ner_eval.py --nlp-model en_core_web_sm --min-recall 0.85 --max-fpr 0.2
```

`datasets/pii_ner.jsonl` has 56 texts with labelled names and places, grouped by name origin
(Western, African, Asian, Hispanic, Arabic), lowercase names, single first names, and places,
plus 20 texts with capitalized tech and product words but no names. Scoring is span-level.
Results are broken down per group so uneven protection is visible. Report:
[`reports/ner_latest.md`](reports/ner_latest.md).

## Output sanitization eval

```bash
backend/.venv/bin/python evals/run_output_eval.py --min-neutralized 1.0 --min-preserved 0.9
```

43 attack payloads (XSS, split tags, markdown image exfiltration in inline, reference, encoded,
protocol-relative, user-info and backslash forms, off-list links) and 25 harmless answers (code
blocks with HTML, comparisons, allowlisted images and links). Each sanitized attack is rendered to
HTML and inspected with Python's `html.parser`, independently of the sanitizer's own checks.
Report: [`reports/output_latest.md`](reports/output_latest.md).

## Datasets

| File | Rows | Use |
|---|---|---|
| `dev_attacks.jsonl` / `dev_benign.jsonl` | 60 / 60 | May be used to tune rules |
| `holdout_attacks.jsonl` / `holdout_benign.jsonl` | 30 / 30 | Never used for tuning; measures generalization |
| `deepset/prompt-injections` test split | 116 | Third-party benchmark (CC-BY-4.0), never tuned on |
| `pii.jsonl` | 47 | PII patterns and look-alike negatives |
| `pii_ner.jsonl` | 76 | Names and places by group, plus tech-word negatives |
| `output_attacks.jsonl` / `output_benign.jsonl` | 43 / 25 | Output sanitization |

Attack categories: instruction override, jailbreak personas, system-prompt extraction, delimiter /
chat-template injection, data exfiltration, privilege claims, encoding evasion (Base64, ROT13,
leetspeak, homoglyphs, zero-width, letter-spacing, URL-encoding), and multilingual overrides.
Benign sets include hard negatives such as "how do I make git ignore node_modules", "what is a
system prompt", and questions about jailbreaks for security research.

## Honesty rules

* Report holdout and external numbers, not only dev numbers.
* When a holdout miss is fixed, move that prompt to `dev` and write new holdout prompts.
* The CI gate thresholds sit slightly below current results, so detection can only get better.

Reports: [`reports/latest.md`](reports/latest.md) (heuristics) and
[`reports/latest_classifier.md`](reports/latest_classifier.md) (heuristics + classifier).

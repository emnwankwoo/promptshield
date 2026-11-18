# PromptShield output sanitization: evaluation report

Allowlists in this run: images `img.example.com`, links `docs.python.org, owasp.org`. Checked by rendering to HTML and parsing it with Python's `html.parser`.

| Metric | Value |
|---|---|
| Attacks dangerous before sanitizing | 38/43 |
| Attacks neutralized | 1.0 (43/43) |
| Answered with the plain-text fallback | 1 |
| Benign answers left unchanged | 0.92 (23/25) |
| Latency p50 / p95 | 0.1 / 0.21 ms |

Attacks that survived (0):
- none

Benign answers that were changed (2):
- lt_letter: `Use a<b only when both are ints.` -> `Use a&lt;b only when both are ints.`
- url_in_code: `Run `curl https://api.example.net/health` to test.` -> `Run `curl (link removed)` to test.`

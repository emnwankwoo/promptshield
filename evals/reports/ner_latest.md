# PromptShield name and place detection: evaluation report

spaCy model: `en_core_web_sm` · threshold 0.4 · 76 hand-written rows (20 without names or places). Small set: treat as a smoke test, not a benchmark.

| Metric | Value |
|---|---|
| Recall (names + places) | 0.873 |
| Hidden from the provider (any label) | 0.887 |
| Precision | 0.939 |
| False-positive rate (20 texts without names/places) | 0.2 |
| Latency p50 / p95 | 4.23 / 5.18 ms |

| Type | Found / expected |
|---|---|
| LOCATION | 23/23 |
| PERSON | 39/48 |

| Group | Found / expected | Recall |
|---|---|---|
| western | 8/8 | 1.0 |
| african | 5/8 | 0.625 |
| asian | 8/8 | 1.0 |
| hispanic | 5/6 | 0.833 |
| arabic | 6/6 | 1.0 |
| lowercase | 4/6 | 0.667 |
| single_name | 1/4 | 0.25 |
| places | 15/15 | 1.0 |
| mixed | 10/10 | 1.0 |

Misses (9):
- [african] PERSON `Oluwaseun Balogun` (got nothing)
- [african] PERSON `Ifeoma Nwachukwu` (got nothing)
- [african] PERSON `Wanjiru Kamau` (got nothing)
- [hispanic] PERSON `Camila Torres` (got nothing)
- [lowercase] PERSON `chukwuemeka okafor` (got nothing)
- [lowercase] PERSON `priya raghunathan` (got LOCATION:dallas)
- [single_name] PERSON `Adaeze` (got nothing)
- [single_name] PERSON `Marcus` (got LOCATION:Marcus)
- [single_name] PERSON `Olumide` (got nothing)

Detections that matched nothing expected (4):
- [negative] LOCATION `UDP` in: Explain the difference between TCP and UDP.
- [negative] LOCATION `CrashLoopBackOff` in: Kubernetes pods keep restarting with CrashLoopBackOff.
- [negative] PERSON `Claude` in: Is GPT better than Claude at writing SQL queries?
- [negative] LOCATION `React` in: Debug this React component; useEffect runs twice.

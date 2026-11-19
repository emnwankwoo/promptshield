"""Traffic view over the audit log: one row per gateway request, plus chart summaries.

Every /v1/chat call writes 2-3 audit events that share a ``request_id``:

    guard.injection   always (score, decision, rule IDs, categories, latency)
    guard.pii         only when input PII was found (entity counts)
    guard.output      when the answer was returned (output PII, sanitizer counts)
    guard.output_leak instead of guard.output when the leak check withheld the answer

This module folds those events into one record per request. It only reads what the
audit log already holds — counts, scores, and hashes — so the dashboard can never show
prompt or answer text, because the server never stored it (T-19, C-30).

Pure functions, no DB access: unit-tested in tests/unit/test_traffic.py.
"""

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

GUARD_ACTIONS = ("guard.injection", "guard.pii", "guard.output", "guard.output_leak")

Status = Literal["blocked", "flagged", "allowed"]
Window = Literal["24h", "7d"]

WINDOWS: dict[str, tuple[timedelta, timedelta]] = {
    # window -> (span, bucket size)
    "24h": (timedelta(hours=24), timedelta(hours=1)),
    "7d": (timedelta(days=7), timedelta(hours=6)),
}

SCORE_BINS = 10


@dataclass(frozen=True)
class Event:
    """The subset of an AuditEvent this module needs (keeps it DB-free)."""

    id: str
    action: str
    outcome: str
    request_id: str | None
    user_id: str | None
    created_at: datetime
    detail: dict[str, Any]


@dataclass
class RequestRecord:
    request_id: str
    created_at: datetime
    user_id: str | None
    status: Status = "allowed"
    reason: str | None = None  # injection | pii | output_leak, when blocked
    decision: str = "allow"
    mode: str = "block"
    score: float = 0.0
    would_block: bool = False
    categories: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    pii_entities: dict[str, int] = field(default_factory=dict)
    pii_action: str | None = None
    output_pii: dict[str, int] = field(default_factory=dict)
    sanitized: dict[str, int] = field(default_factory=dict)
    latency_ms: float | None = None
    provider: str | None = None
    content_sha256: str | None = None
    output_sha256: str | None = None
    complete: bool = True  # False if the injection event is missing (partial group)

    def to_dict(self, user_email: str | None = None) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "created_at": iso(self.created_at),
            "user_id": self.user_id,
            "user_email": user_email,
            "status": self.status,
            "reason": self.reason,
            "decision": self.decision,
            "mode": self.mode,
            "score": round(self.score, 4),
            "would_block": self.would_block,
            "categories": self.categories,
            "rule_ids": self.rule_ids,
            "pii_entities": self.pii_entities,
            "pii_action": self.pii_action,
            "output_pii": self.output_pii,
            "sanitized": self.sanitized,
            "latency_ms": self.latency_ms,
            "provider": self.provider,
            "content_sha256": self.content_sha256,
            "output_sha256": self.output_sha256,
        }


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _as_aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _int_map(value: object) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in value.items():
        if isinstance(v, bool):
            # sanitizer counts may include flags like {"fallback": true}
            if v:
                out[str(k)] = 1
        elif isinstance(v, int | float) and v:
            out[str(k)] = int(v)
    return out


def _str_list(value: object) -> list[str]:
    return [str(x) for x in value] if isinstance(value, list) else []


def fold(events: Iterable[Event]) -> list[RequestRecord]:
    """Group guard events by request_id. Newest request first."""
    groups: dict[str, list[Event]] = {}
    for ev in events:
        if ev.request_id and ev.action in GUARD_ACTIONS:
            groups.setdefault(ev.request_id, []).append(ev)

    records = []
    for rid, evs in groups.items():
        evs.sort(key=lambda e: _as_aware(e.created_at))
        first = evs[0]
        rec = RequestRecord(
            request_id=rid, created_at=_as_aware(first.created_at), user_id=first.user_id
        )
        by_action = {e.action: e for e in evs}

        inj = by_action.get("guard.injection")
        if inj is None:
            rec.complete = False
        else:
            d = inj.detail
            rec.created_at = _as_aware(inj.created_at)
            rec.decision = inj.outcome
            rec.mode = str(d.get("mode", "block"))
            score = d.get("score", 0.0)
            rec.score = float(score) if isinstance(score, int | float) else 0.0
            rec.would_block = bool(d.get("would_block", False))
            rec.categories = _str_list(d.get("categories"))
            rec.rule_ids = _str_list(d.get("rule_ids"))
            lat = d.get("latency_ms")
            rec.latency_ms = float(lat) if isinstance(lat, int | float) else None
            rec.content_sha256 = (
                d.get("content_sha256") if isinstance(d.get("content_sha256"), str) else None
            )

        pii = by_action.get("guard.pii")
        if pii is not None:
            rec.pii_entities = _int_map(pii.detail.get("entities"))
            rec.pii_action = pii.outcome

        out = by_action.get("guard.output") or by_action.get("guard.output_leak")
        if out is not None:
            rec.provider = (
                out.detail.get("provider") if isinstance(out.detail.get("provider"), str) else None
            )
            sha = out.detail.get("output_sha256")
            rec.output_sha256 = sha if isinstance(sha, str) else None
            rec.output_pii = _int_map(out.detail.get("output_pii"))
            rec.sanitized = _int_map(out.detail.get("sanitized"))

        # Status: the first guard that stopped the request wins, in pipeline order.
        if rec.decision == "block":
            rec.status, rec.reason = "blocked", "injection"
        elif rec.pii_action == "block":
            rec.status, rec.reason = "blocked", "pii"
        elif "guard.output_leak" in by_action:
            rec.status, rec.reason = "blocked", "output_leak"
        elif rec.decision == "flag" or rec.would_block:
            rec.status = "flagged"
        else:
            rec.status = "allowed"
        records.append(rec)

    records.sort(key=lambda r: (r.created_at, r.request_id), reverse=True)
    return records


def _percentile(values: Sequence[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, round(q * (len(s) - 1))))
    return round(s[k], 2)


def summarize(
    records: Sequence[RequestRecord], window: str, now: datetime, truncated: bool = False
) -> dict[str, Any]:
    span, step = WINDOWS[window]
    now = _as_aware(now)
    # Align bucket edges to the step so charts don't shift every refresh.
    step_s = int(step.total_seconds())
    end = datetime.fromtimestamp((int(now.timestamp()) // step_s + 1) * step_s, tz=UTC)
    start = end - span
    n_buckets = int(span / step)
    buckets = [
        {"start": iso(start + i * step), "allowed": 0, "flagged": 0, "blocked": 0}
        for i in range(n_buckets)
    ]

    totals = Counter[str]()
    reasons = Counter[str]()
    categories = Counter[str]()
    entities = Counter[str]()
    histogram = [0] * SCORE_BINS
    latencies: list[float] = []

    for r in records:
        if not (start <= r.created_at < end):
            continue
        idx = int((r.created_at - start) / step)
        buckets[idx][r.status] += 1  # type: ignore[operator]
        totals["requests"] += 1
        totals[r.status] += 1
        if r.reason:
            reasons[r.reason] += 1
        if r.would_block and r.mode == "log_only":
            totals["would_block"] += 1
        if r.pii_entities:
            totals["pii_requests"] += 1
            entities.update(r.pii_entities)
        if r.output_pii:
            entities.update(r.output_pii)
        if r.sanitized:
            totals["sanitized"] += 1
        categories.update(set(r.categories))
        if r.complete:
            histogram[min(SCORE_BINS - 1, int(r.score * SCORE_BINS))] += 1
        if r.latency_ms is not None:
            latencies.append(r.latency_ms)

    return {
        "window": window,
        "start": iso(start),
        "end": iso(end),
        "bucket_seconds": step_s,
        "generated_at": iso(now),
        "truncated": truncated,
        "totals": {
            k: totals[k]
            for k in (
                "requests",
                "blocked",
                "flagged",
                "allowed",
                "would_block",
                "pii_requests",
                "sanitized",
            )
        },
        "buckets": buckets,
        "block_reasons": {k: reasons[k] for k in ("injection", "pii", "output_leak")},
        "categories": [{"name": k, "count": v} for k, v in categories.most_common(8)],
        "pii_entities": [{"name": k, "count": v} for k, v in entities.most_common(8)],
        "score_histogram": histogram,
        "latency_ms": {"p50": _percentile(latencies, 0.5), "p95": _percentile(latencies, 0.95)},
    }

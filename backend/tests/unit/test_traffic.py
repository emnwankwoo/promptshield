"""Folding guard audit events into per-request traffic rows and chart summaries."""

from datetime import UTC, datetime, timedelta

from app.traffic import Event, fold, summarize

NOW = datetime(2026, 11, 18, 12, 30, tzinfo=UTC)


def ev(rid, action, outcome, detail=None, at=NOW, user="u1", eid=None):  # type: ignore[no-untyped-def]
    return Event(
        id=eid or f"{rid}-{action}",
        action=action,
        outcome=outcome,
        request_id=rid,
        user_id=user,
        created_at=at,
        detail=detail or {},
    )


def inj(rid, decision="allow", score=0.05, at=NOW, **extra):  # type: ignore[no-untyped-def]
    return ev(
        rid,
        "guard.injection",
        decision,
        {"score": score, "mode": "block", "latency_ms": 0.4, **extra},
        at,
    )


def test_allowed_request():
    [r] = fold([inj("r1"), ev("r1", "guard.output", "allow", {"provider": "mock"})])
    assert (r.status, r.reason, r.provider) == ("allowed", None, "mock")


def test_status_follows_pipeline_order():
    rows = {
        r.request_id: r
        for r in fold(
            [
                inj("inj", "block", 0.9, categories=["instruction_override"]),
                inj("pii"),
                ev("pii", "guard.pii", "block", {"entities": {"US_SSN": 1}}),
                inj("leak"),
                ev("leak", "guard.output_leak", "block", {"canary_leaked": True}),
                inj("flag", "flag", 0.5),
            ]
        )
    }
    assert (rows["inj"].status, rows["inj"].reason) == ("blocked", "injection")
    assert rows["inj"].categories == ["instruction_override"]
    assert (rows["pii"].status, rows["pii"].reason) == ("blocked", "pii")
    assert (rows["leak"].status, rows["leak"].reason) == ("blocked", "output_leak")
    assert rows["flag"].status == "flagged"


def test_log_only_would_block_counts_as_flagged():
    [r] = fold([inj("r1", "flag", 0.92, would_block=True, mode="log_only")])
    assert r.status == "flagged" and r.would_block and r.mode == "log_only"


def test_redacted_and_sanitized_requests_are_still_allowed():
    [r] = fold(
        [
            inj("r1"),
            ev("r1", "guard.pii", "redacted", {"entities": {"EMAIL_ADDRESS": 2}}),
            ev(
                "r1",
                "guard.output",
                "sanitized",
                {"sanitized": {"images_removed": 1, "fallback": False}},
            ),
        ]
    )
    assert r.status == "allowed"
    assert r.pii_entities == {"EMAIL_ADDRESS": 2}
    assert r.sanitized == {"images_removed": 1}  # false flags and zeros dropped


def test_non_guard_and_orphan_events_are_ignored():
    rows = fold(
        [inj("r1"), ev("r1", "auth.login", "success"), ev(None, "guard.injection", "allow")]
    )
    assert [r.request_id for r in rows] == ["r1"]


def test_missing_injection_event_is_marked_partial():
    [r] = fold([ev("r1", "guard.output", "allow")])
    assert r.complete is False


def test_newest_first():
    rows = fold([inj("old", at=NOW - timedelta(hours=2)), inj("new", at=NOW)])
    assert [r.request_id for r in rows] == ["new", "old"]


def test_hostile_detail_values_do_not_crash():
    [r] = fold(
        [
            ev(
                "r1",
                "guard.injection",
                "allow",
                {"score": "high", "categories": "x", "latency_ms": None},
            )
        ]
    )
    assert r.score == 0.0 and r.categories == [] and r.latency_ms is None


def test_summary_buckets_totals_and_histogram():
    events = [
        inj("a", "allow", 0.05, at=NOW - timedelta(minutes=10)),
        inj("b", "block", 0.95, at=NOW - timedelta(hours=3), categories=["jailbreak", "jailbreak"]),
        inj("c", "flag", 0.45, at=NOW - timedelta(hours=3)),
        ev("c", "guard.pii", "redacted", {"entities": {"PERSON": 1}}, at=NOW - timedelta(hours=3)),
        inj("old", at=NOW - timedelta(days=3)),  # outside 24h
    ]
    s = summarize(fold(events), "24h", NOW)
    assert s["totals"]["requests"] == 3
    assert (s["totals"]["blocked"], s["totals"]["flagged"], s["totals"]["allowed"]) == (1, 1, 1)
    assert s["totals"]["pii_requests"] == 1
    assert s["block_reasons"]["injection"] == 1
    assert s["categories"] == [{"name": "jailbreak", "count": 1}]  # counted once per request
    assert s["pii_entities"] == [{"name": "PERSON", "count": 1}]
    assert len(s["buckets"]) == 24 and sum(b["blocked"] for b in s["buckets"]) == 1
    assert (
        s["score_histogram"][0] == 1
        and s["score_histogram"][4] == 1
        and s["score_histogram"][9] == 1
    )
    assert s["latency_ms"]["p50"] == 0.4


def test_summary_bucket_edges_are_aligned():
    s = summarize([], "7d", NOW)
    assert len(s["buckets"]) == 28 and s["bucket_seconds"] == 6 * 3600
    assert s["buckets"][0]["start"].endswith(("00:00:00Z", "06:00:00Z", "12:00:00Z", "18:00:00Z"))
    assert s["totals"]["requests"] == 0 and s["latency_ms"]["p95"] is None

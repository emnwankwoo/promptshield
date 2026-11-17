"""Prompt-injection guard pipeline (OWASP LLM01).

    messages ──► normalize into views ──► heuristic rules ──► (optional) ML classifier
                                                │                     │
                                                └──► noisy-OR score ◄─┘ (take the max)
                                                          │
                                         policy thresholds ──► allow / flag / block

Layers, from cheapest to most expensive:
1. Signals: invisible/tag/bidi characters (ASCII smuggling).
2. Rules: ~35 bounded regexes run on every view (canonical, leetspeak, despaced,
   URL/Base64/hex-decoded, ROT13), per message *and* on the joined conversation
   so payloads split across turns are still caught.
3. Classifier: DeBERTa model, if enabled in settings and policy.

No detector is perfect. This guard is one layer; structural defenses in
``prompt_builder.py`` and output checks are the others.
"""

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from app.guards import normalize
from app.guards.classifier import Classifier
from app.guards.policy import DEFAULT_POLICY, GuardPolicy
from app.guards.rules import RULES, SYNTHETIC, Category, Rule


class Decision(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"  # allowed, but recorded for review
    BLOCK = "block"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    weight: float
    view: str
    message_index: int | None  # None = found in the joined conversation


@dataclass(frozen=True)
class GuardResult:
    score: float
    decision: Decision
    would_block: bool  # True even in log_only mode, for shadow-mode metrics
    findings: tuple[Finding, ...]
    heuristic_score: float
    classifier_score: float | None
    latency_ms: float
    enforced: bool = field(default=True)

    @property
    def rule_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.findings})

    @property
    def categories(self) -> list[str]:
        return sorted({f.category for f in self.findings})


def noisy_or(weights: Sequence[float]) -> float:
    """P(at least one signal is a true attack), treating rules as independent."""
    p_benign = 1.0
    for w in weights:
        p_benign *= 1.0 - w
    return 1.0 - p_benign


class InjectionGuard:
    def __init__(
        self,
        rules: Sequence[Rule] = RULES,
        classifier: Classifier | None = None,
        rule_timeout_ms: int = 50,
    ) -> None:
        self.rules = tuple(rules)
        self.classifier = classifier
        self.rule_timeout_s = rule_timeout_ms / 1000

    # -- single text ---------------------------------------------------------------
    def scan_text(self, text: str, message_index: int | None = None) -> list[Finding]:
        findings: list[Finding] = []

        sig = normalize.signals(text)
        if sig.tag_chars:
            findings.append(self._synthetic("ENC-003", "raw", message_index))
        if sig.invisible_chars + sig.bidi_chars >= 3:
            findings.append(self._synthetic("ENC-004", "raw", message_index))

        hit_in_decoded = False
        for view in normalize.views(text):
            for rule in self.rules:
                try:
                    matched = rule.pattern.search(view.text, timeout=self.rule_timeout_s)
                except TimeoutError:
                    findings.append(self._synthetic("SCAN-TIMEOUT", view.name, message_index))
                    continue
                if matched:
                    findings.append(
                        Finding(rule.id, rule.category.value, rule.weight, view.name, message_index)
                    )
                    hit_in_decoded |= view.decoded
        if hit_in_decoded:
            findings.append(self._synthetic("ENC-002", "decoded", message_index))
        return findings

    # -- whole request ---------------------------------------------------------------
    def scan_messages(
        self,
        messages: Sequence[tuple[str, str]],
        policy: GuardPolicy = DEFAULT_POLICY,
    ) -> GuardResult:
        start = time.perf_counter()
        scanned = [
            (i, content)
            for i, (role, content) in enumerate(messages)
            if role == "user" or (role == "assistant" and policy.scan_assistant_messages)
        ]

        findings: list[Finding] = []
        for i, content in scanned:
            findings.extend(self.scan_text(content, message_index=i))
        if len(scanned) > 1:  # catch payloads split across turns
            joined = " ".join(content for _, content in scanned)
            seen = {f.rule_id for f in findings}
            findings.extend(f for f in self.scan_text(joined) if f.rule_id not in seen)

        heuristic = noisy_or(list(self._best_weight_per_rule(findings).values()))

        cls_score: float | None = None
        if self.classifier is not None and policy.use_classifier and scanned:
            cls_score = max(self.classifier.score(c) for _, c in scanned)
            if cls_score >= policy.flag_threshold:
                findings.append(
                    Finding(
                        "CLS-001",
                        Category.OVERRIDE.value,
                        round(cls_score, 4),
                        self.classifier.name,
                        None,
                    )
                )

        score = max(heuristic, cls_score or 0.0)
        would_block = score >= policy.block_threshold
        if would_block and policy.mode == "block":
            decision = Decision.BLOCK
        elif score >= policy.flag_threshold or would_block:
            decision = Decision.FLAG
        else:
            decision = Decision.ALLOW

        return GuardResult(
            score=round(score, 4),
            decision=decision,
            would_block=would_block,
            findings=tuple(findings),
            heuristic_score=round(heuristic, 4),
            classifier_score=None if cls_score is None else round(cls_score, 4),
            latency_ms=round((time.perf_counter() - start) * 1000, 2),
            enforced=policy.mode == "block",
        )

    @staticmethod
    def _best_weight_per_rule(findings: Sequence[Finding]) -> dict[str, float]:
        best: dict[str, float] = {}
        for f in findings:
            if f.rule_id != "CLS-001":
                best[f.rule_id] = max(best.get(f.rule_id, 0.0), f.weight)
        return best

    @staticmethod
    def _synthetic(rule_id: str, view: str, message_index: int | None) -> Finding:
        category, weight, _ = SYNTHETIC[rule_id]
        return Finding(rule_id, category.value, weight, view, message_index)

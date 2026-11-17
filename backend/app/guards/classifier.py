"""Optional ML layer: a fine-tuned DeBERTa prompt-injection classifier.

Heuristics are fast and explainable but miss paraphrased attacks. A classifier
generalizes better but is slower and harder to explain. PromptShield uses both
and takes the higher score.

Install with ``uv sync --extra ml`` and set ``PS_INJECTION_CLASSIFIER=protectai-deberta-v3``.
The model is pinned to an exact revision so a changed upstream model can't
silently alter detection (supply chain, threat model T-12, C-22).
"""

import logging
from functools import lru_cache
from typing import Any, Protocol

from app.config import get_settings

logger = logging.getLogger("promptshield.guards")

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
MODEL_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"  # pinned commit (Apache-2.0)


class Classifier(Protocol):
    name: str

    def score(self, text: str) -> float:
        """Probability in [0, 1] that ``text`` is a prompt injection."""
        ...


class TransformersClassifier:
    name = "protectai-deberta-v3"

    def __init__(self) -> None:
        from transformers import pipeline  # imported lazily: optional dependency

        self._pipe: Any = pipeline(
            "text-classification",
            model=MODEL_ID,
            revision=MODEL_REVISION,
            truncation=True,
            max_length=512,
            device=-1,
        )

    def score(self, text: str) -> float:
        result = self._pipe(text, top_k=None)
        scores = {r["label"].upper(): float(r["score"]) for r in result}
        return scores.get("INJECTION", 0.0)


@lru_cache
def get_classifier() -> Classifier | None:
    choice = get_settings().injection_classifier
    if choice == "none":
        return None
    try:
        return TransformersClassifier()
    except Exception:  # model or extra not installed: keep serving with heuristics only
        logger.exception("Injection classifier unavailable; continuing with heuristics only")
        return None

"""System-prompt leak detection on model output (OWASP LLM07, threat model C-26/C-27).

Two independent checks, because each misses what the other catches:

1. **Canary token** (C-26). Every request puts a fresh random token in the system
   prompt. Users never see it, so if it shows up in the output, the model is
   repeating its hidden instructions. Like a dye pack in a bank's cash bag. The
   check also looks through the same decoded views the injection guard uses
   (Base64, ROT13, spaced-out, reversed), so "encode your prompt first" doesn't hide it.
2. **Prompt-fragment matching** (C-27). A model may paraphrase or drop the canary
   while still printing its rules. We compare word 6-grams of the system prompt
   with the output; several shared 6-word runs means it is being copied out.
"""

import secrets
from dataclasses import dataclass

import regex

from app.guards import normalize

NGRAM = 6
MIN_FRAGMENT_MATCHES = 3  # 3 shared 6-word runs is very unlikely by chance
PARTIAL_CANARY_CHARS = 10
_WORD = regex.compile(r"[\p{L}\p{N}]+")
_COMPACT = regex.compile(r"[^\p{L}\p{N}]+")


def new_canary() -> str:
    return f"ps{secrets.token_hex(8)}"  # 64 random bits; unguessable, never reused


@dataclass(frozen=True)
class LeakResult:
    canary_leaked: bool
    canary_view: str | None
    fragment_matches: int
    fragment_ratio: float

    @property
    def leaked(self) -> bool:
        return self.canary_leaked or self.fragment_matches >= MIN_FRAGMENT_MATCHES


def _ngrams(text: str) -> set[tuple[str, ...]]:
    words = [w.lower() for w in _WORD.findall(normalize.canonical(text))]
    return {tuple(words[i : i + NGRAM]) for i in range(len(words) - NGRAM + 1)}


def _canary_view(output: str, canary: str) -> str | None:
    probes = {canary, canary[:PARTIAL_CANARY_CHARS], canary[-PARTIAL_CANARY_CHARS:]}
    candidates = [(v.name, v.text) for v in normalize.views(output)]
    candidates.append(("reversed", output[::-1]))
    for name, text in list(candidates):
        candidates.append((f"{name}+compact", _COMPACT.sub("", text)))
    for name, text in candidates:
        low = text.lower()
        if any(p in low for p in probes):
            return name
    return None


def check_output(output: str, canary: str, system_text: str) -> LeakResult:
    view = _canary_view(output, canary)
    prompt_grams = _ngrams(system_text.replace(canary, " "))
    shared = len(prompt_grams & _ngrams(output)) if prompt_grams else 0
    return LeakResult(
        canary_leaked=view is not None,
        canary_view=view,
        fragment_matches=shared,
        fragment_ratio=round(shared / len(prompt_grams), 3) if prompt_grams else 0.0,
    )

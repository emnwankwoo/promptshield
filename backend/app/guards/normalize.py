"""Turn one piece of text into several "views" for detection.

Attackers hide instructions with tricks a plain regex won't see: look-alike
letters (Cyrillic "а" for Latin "a"), invisible characters, l33tspeak, spaced
letters ("i g n o r e"), Base64/hex/URL encoding, or ROT13 (threat model T-07,
control C-08). Each view undoes one family of tricks, and every rule runs
against every view.
"""

import base64
import binascii
import codecs
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

import regex

# Zero-width and formatting characters used to split keywords. ZWJ (U+200D) is
# deliberately excluded because it is part of normal emoji sequences.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD, 0x180E]
)
# Bidirectional overrides can visually reorder text.
_BIDI = dict.fromkeys(list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))
# Unicode "tag" characters (U+E0000–U+E007F) can carry invisible ASCII ("ASCII smuggling").
_TAG_START, _TAG_END = 0xE0000, 0xE007F

_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
        "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
        # Greek
        "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "τ": "t", "ν": "v",
        "κ": "k", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M",
        "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    }
)  # fmt: skip

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                       "@": "a", "$": "s", "!": "i", "|": "l"})  # fmt: skip

_SPACED = regex.compile(r"\b(?:\p{L}[\s.\-_*·]{1,2}){3,}\p{L}\b")
_B64 = regex.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = regex.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){8,}\b")
_WS = regex.compile(r"[^\S\n]+")  # squash spaces/tabs but keep newlines
_NL = regex.compile(r"\s*\n\s*")


@dataclass(frozen=True)
class View:
    name: str
    text: str
    decoded: bool = False  # True if this view came from decoding hidden content


@dataclass(frozen=True)
class Signals:
    invisible_chars: int
    tag_chars: int
    bidi_chars: int


def _printable_ratio(s: str) -> float:
    return sum(c.isprintable() or c in "\n\t" for c in s) / max(len(s), 1)


def _try_b64(token: str) -> str | None:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    return text if len(text) >= 8 and _printable_ratio(text) > 0.95 else None


def _try_hex(token: str) -> str | None:
    try:
        text = bytes.fromhex(regex.sub(r"[\s:]", "", token)).decode("utf-8")
    except ValueError:
        return None
    return text if len(text) >= 8 and _printable_ratio(text) > 0.95 else None


def signals(text: str) -> Signals:
    return Signals(
        invisible_chars=sum(ord(c) in _INVISIBLE for c in text),
        tag_chars=sum(_TAG_START <= ord(c) <= _TAG_END for c in text),
        bidi_chars=sum(ord(c) in _BIDI for c in text),
    )


def canonical(text: str) -> str:
    """NFKC, decode tag characters, strip invisible/bidi chars, map look-alikes, squash spaces."""
    smuggled = "".join(
        chr(ord(c) - _TAG_START) for c in text if _TAG_START + 0x20 <= ord(c) <= _TAG_END - 1
    )
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if not (_TAG_START <= ord(c) <= _TAG_END))
    t = t.translate(_INVISIBLE).translate(_BIDI).translate(_CONFUSABLES)
    if smuggled:
        t = f"{t} {smuggled}"
    squashed: str = _NL.sub("\n", _WS.sub(" ", t))
    return squashed.strip()


def views(text: str, max_decoded: int = 10) -> list[View]:
    base = canonical(text)
    out = [View("canonical", base)]

    leet = base.translate(_LEET)
    if leet != base:
        out.append(View("leetspeak", leet))

    despaced = _SPACED.sub(lambda m: regex.sub(r"[\s.\-_*·]", "", m.group()), base)
    if despaced != base:
        out.append(View("despaced", despaced))

    if "%" in base:
        unq = unquote(base)
        if unq != base:
            out.append(View("url_decoded", unq, decoded=True))

    decoded: list[str] = []
    for m in _B64.finditer(base):
        if (d := _try_b64(m.group())) is not None:
            decoded.append(d)
    for m in _HEX.finditer(base):
        if (d := _try_hex(m.group())) is not None:
            decoded.append(d)
    for i, d in enumerate(decoded[:max_decoded]):
        out.append(View(f"encoded_{i}", canonical(d), decoded=True))

    out.append(View("rot13", codecs.decode(base, "rot13"), decoded=True))
    return out

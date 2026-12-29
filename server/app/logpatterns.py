"""Groups log messages that were printed by the same statement and differ only in their variable parts.

The method follows Drain (He, Zhu, Zheng, Lyu, 2017): variable parts with a known shape are masked, messages are divided
by their number of words and their first word, and within a division a message joins the most similar pattern or starts
its own. One pass over the messages is enough. See chapter 4.13 of the report.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

WILDCARD = "<*>"
# Share of equal words from which a message belongs to a pattern.
SIMILARITY = 0.5
MAX_WORDS = 60

_MASKS = re.compile(
    r"\{?\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b\}?"  # GUID
    r"|\bhttps?://\S+"
    r"|\b[\w.+-]+@[\w-]+\.[\w.]+"
    r"|\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"  # MAC address
    r"|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"
    r"|\b0x[0-9a-f]+\b"
    r"|\b[a-z]:\\[^\s'\",\]]+"
    r"|(?<![\w<])/(?:[\w.-]+/)+[\w.-]*",
    re.IGNORECASE,
)
_DIGIT = re.compile(r"\d")


@dataclass(slots=True)
class Pattern:
    words: list[str]
    members: list[int] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join(self.words)


def tokens(message: str) -> list[str]:
    masked = _MASKS.sub(WILDCARD, message)
    # A value written after a sign ("uid=0", "rhost=...") is variable, its name is not.
    parts = re.sub(r"([=:])(?=[^\s=:])", r"\1 ", masked).split()[:MAX_WORDS]
    return [WILDCARD if _DIGIT.search(part) or WILDCARD in part else part for part in parts]


def _similarity(pattern: list[str], message: list[str]) -> float:
    same = sum(1 for left, right in zip(pattern, message, strict=True) if left == right and left != WILDCARD)
    fixed = sum(1 for word in pattern if word != WILDCARD)
    return same / fixed if fixed else 1.0


def group(messages: Iterable[str], similarity: float = SIMILARITY) -> list[Pattern]:
    """The patterns of the messages, in the order of their first message. Members are positions in the input."""
    patterns: list[Pattern] = []
    divisions: dict[tuple[int, str], list[Pattern]] = {}
    known: dict[tuple[str, ...], Pattern] = {}
    for position, message in enumerate(messages):
        parts = tokens(message)
        if not parts:
            parts = [WILDCARD]
        key = tuple(parts)
        found = known.get(key)
        if found is None:
            division = divisions.setdefault((len(parts), parts[0]), [])
            best, score = None, 0.0
            for pattern in division:
                value = _similarity(pattern.words, parts)
                if value > score:
                    best, score = pattern, value
            if best is not None and score >= similarity:
                best.words = [left if left == right else WILDCARD for left, right in zip(best.words, parts, strict=True)]
                found = best
            else:
                found = Pattern(parts)
                division.append(found)
                patterns.append(found)
            known[key] = found
        found.members.append(position)
    return patterns


def surprise(count: int, total: int) -> float:
    """How unusual a pattern is, in bits: the information content of one of its records, -log2(count / total)."""
    return -math.log2(count / total) if count and total else 0.0

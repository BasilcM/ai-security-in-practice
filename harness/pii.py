"""Find personal data in prompts, logs and datasets before it reaches a model or a log store.

Regexes alone flag too much (any 16 digits look like a card), so numbers are confirmed with their
check digits: Luhn for card numbers and Verhoeff for Aadhaar. All sample data in this repo is fake.
"""
from __future__ import annotations

import re

_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def luhn_ok(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch) * (2 if i % 2 else 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


PATTERNS = {
    "card": re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
    "aadhaar": re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
    "pan": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
    "phone_in": re.compile(r"(?:\+91[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
}


def find(text: str) -> list[tuple[str, str]]:
    """Return (kind, match) pairs, with check digits verified where the format has them."""
    out, taken = [], []
    for kind in ("card", "aadhaar", "pan", "phone_in", "email"):
        for m in PATTERNS[kind].finditer(text):
            if any(a <= m.start() < b for a, b in taken):
                continue
            digits = re.sub(r"\D", "", m[0])
            if kind == "card" and not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                continue
            if kind == "aadhaar" and not (len(digits) == 12 and verhoeff_ok(digits)):
                continue
            out.append((kind, m[0]))
            taken.append((m.start(), m.end()))
    return out


def mask(text: str) -> str:
    for kind, s in find(text):
        keep = re.sub(r"\D", "", s)[-4:] if kind in ("card", "aadhaar", "phone_in") else ""
        text = text.replace(s, f"[{kind}{' ••••' + keep if keep else ''}]")
    return text

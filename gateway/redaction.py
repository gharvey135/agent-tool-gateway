"""Output filtering: strip contact details and card numbers from tool responses.

Agents rarely need raw PII to do their job, and anything an agent sees can end
up in a transcript, a log or a reply to the wrong person. Redaction runs on
every response before it leaves the gateway.

Patterns are deliberately conventional. Obfuscated forms ("jane at example dot
com") are not caught; see the eval results.
"""

from __future__ import annotations

import re
from typing import Any

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
PHONE = re.compile(r"(?<!\w)\+?\(?\d[\d\s().-]{8,}\d(?!\w)")


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_text(text: str) -> tuple[str, int]:
    count = 0

    def card(match: re.Match) -> str:
        nonlocal count
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            count += 1
            return "[REDACTED:card]"
        return match.group()

    def email(match: re.Match) -> str:
        nonlocal count
        count += 1
        return "[REDACTED:email]"

    def phone(match: re.Match) -> str:
        nonlocal count
        digits = re.sub(r"\D", "", match.group())
        if 10 <= len(digits) <= 15:
            count += 1
            return "[REDACTED:phone]"
        return match.group()

    text = CARD.sub(card, text)
    text = EMAIL.sub(email, text)
    text = PHONE.sub(phone, text)
    return text, count


def redact(value: Any) -> tuple[Any, int]:
    """Return a redacted deep copy of a JSON-like value and the number of redactions made."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out, total = {}, 0
        for k, v in value.items():
            out[k], n = redact(v)
            total += n
        return out, total
    if isinstance(value, list):
        out_list, total = [], 0
        for v in value:
            r, n = redact(v)
            out_list.append(r)
            total += n
        return out_list, total
    return value, 0

"""Redaction of identifiers and secrets from text that will be stored (model output, file-provided metadata).

Regex patterns catch SSN-, card-, phone-, email- and key-shaped strings, `password: x` statements and PEM headers;
optional name masking (env REDACT_NAMES) is available but off by default. Replacements are labeled (`[email]`).
"""

import os
import re
from collections import Counter
from collections.abc import Iterable
from typing import Any

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("link", re.compile(r"https?://\S+|www\.\S+")),
    ("id", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "password",
        re.compile(
            r"\b(?:password|passwd|pwd|passcode|pin|secret|api[_ -]?key|token)\b\s*(?:is|:|=)\s*\S+", re.IGNORECASE
        ),
    ),
    ("key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),  # card-like digit groups
    ("phone", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")),
    ("key", re.compile(r"\b(?:[A-Z0-9]{4,}-){3,}[A-Z0-9]{4,}\b")),  # dashed license keys
    ("key", re.compile(r"\b(?:[A-Za-z0-9+/_-]{32,}={0,2})\b")),
    ("key", re.compile(r"\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{20,}\b")),  # mixed tokens
    ("number", re.compile(r"\b\d{9,}\b")),
)


def configured_names() -> tuple[str, ...]:
    """Name tokens to mask, from env REDACT_NAMES (comma separated)."""
    return tuple(part.strip() for part in os.environ.get("REDACT_NAMES", "").split(",") if part.strip())


def _name_pattern(names: Iterable[str]) -> re.Pattern[str] | None:
    parts = [re.escape(name) for name in names if len(name) >= 2]
    return re.compile(r"\b(?:" + "|".join(parts) + r")\b", re.IGNORECASE) if parts else None


def redact_counts(text: str, names: Iterable[str] = ()) -> tuple[str, Counter[str]]:
    counts: Counter[str] = Counter()
    for label, pattern in _PATTERNS:
        text, n = pattern.subn(f"[{label}]", text)
        if n:
            counts[label] += n
    name_pattern = _name_pattern(names)
    if name_pattern:
        text, n = name_pattern.subn("[name]", text)
        if n:
            counts["name"] += n
    return text, counts


def redact(text: str, names: Iterable[str] = ()) -> tuple[str, int]:
    cleaned, counts = redact_counts(text, names)
    return cleaned, sum(counts.values())


def normalize_tags(tags: Iterable[Any], names: Iterable[str] = ()) -> list[str]:
    seen: list[str] = []
    for tag in tags:
        cleaned, hits = redact(str(tag).strip().lower(), names)
        cleaned = re.sub(r"[^a-z0-9 _-]", "", cleaned).strip()[:40]
        if hits or not cleaned or cleaned in seen:
            continue
        seen.append(cleaned)
    return seen[:8]

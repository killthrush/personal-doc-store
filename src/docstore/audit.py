"""Redaction audit: counts leftover identifiers or configured names in stored text. Never returns matched text.

Checks classification titles/summaries, tag names, and blob metadata. `--fix` scrubs classification title/summary in
place (the only stored free text the model writes); tags and metadata are reported only.
"""

import json
from collections import Counter
from collections.abc import Iterable

from sqlalchemy import Engine, text

from docstore.classify import redact_counts


def _tally(totals: Counter[str], field: str, value: str | None, names: Iterable[str]) -> bool:
    if not value:
        return False
    _, counts = redact_counts(value, names)
    for label, n in counts.items():
        totals[f"{field}:{label}"] += n
    return bool(counts)


def audit(engine: Engine, names: Iterable[str] = (), fix: bool = False) -> tuple[Counter[str], int]:
    """Returns (counts keyed `field:label`, rows scrubbed)."""
    names = tuple(names)
    totals: Counter[str] = Counter()
    fixed = 0
    with engine.begin() as c:
        rows = c.execute(text("SELECT id, title, summary FROM classification")).all()
        for row in rows:
            hit_title = _tally(totals, "title", row.title, names)
            hit_summary = _tally(totals, "summary", row.summary, names)
            if fix and (hit_title or hit_summary):
                title = redact_counts(row.title, names)[0] if row.title else row.title
                summary = redact_counts(row.summary, names)[0] if row.summary else row.summary
                c.execute(
                    text("UPDATE classification SET title = :t, summary = :s WHERE id = :id"),
                    {"t": title, "s": summary, "id": row.id},
                )
                fixed += 1
        for (name,) in c.execute(text("SELECT name FROM tag")):
            _tally(totals, "tag", name, names)
        for (meta,) in c.execute(text("SELECT meta FROM blob WHERE meta <> '{}'::jsonb")):
            _tally(totals, "meta", json.dumps(meta, default=str), names)
    return totals, fixed

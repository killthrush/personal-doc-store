"""Redaction audit: counts leftover identifiers or configured names in stored text. Never returns matched text.

Checks classification titles/summaries, tag names, and blob metadata (per field). `fix` scrubs classification
title/summary and metadata string fields in place. A finding the user reviewed can be acknowledged (`acknowledge`):
the acknowledgement is bound to a digest of the exact value, so it stops applying if the value changes.

`expunge` is the one deliberate exception to the append-only catalog: it removes every record of a blob so a file
whose NAME discloses something can be renamed on disk and re-indexed cleanly. It never touches files on disk.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from sqlalchemy import Connection, Engine, text

from docstore.redact import redact, redact_counts


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _tally(totals: Counter[str], field: str, value: str | None, names: Iterable[str]) -> bool:
    if not value:
        return False
    _, counts = redact_counts(value, names)
    for label, n in counts.items():
        totals[f"{field}:{label}"] += n
    return bool(counts)


def scrub_value(value: Any, names: Iterable[str]) -> Any:
    """Redacted copy of a metadata value (strings, and strings inside lists and dicts)."""
    if isinstance(value, str):
        return redact(value, names)[0]
    if isinstance(value, list):
        return [scrub_value(item, names) for item in value]
    if isinstance(value, dict):
        return {key: scrub_value(item, names) for key, item in value.items()}
    return value


def _acked(c: Connection) -> set[tuple[str, str, str]]:
    rows = c.execute(text("SELECT sha256, field, value_digest FROM audit_ack"))
    return {(sha, field, digest) for sha, field, digest in rows}


def audit(engine: Engine, names: Iterable[str] = (), fix: bool = False) -> tuple[Counter[str], int]:
    """Returns (counts keyed `field:label`, rows scrubbed)."""
    names = tuple(names)
    totals: Counter[str] = Counter()
    fixed = 0
    with engine.begin() as c:
        for row in c.execute(text("SELECT id, title, summary FROM classification")).all():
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
        acked = _acked(c)
        for sha, meta in c.execute(text("SELECT sha256, meta FROM blob WHERE meta <> '{}'::jsonb")).all():
            scrubbed = dict(meta)
            changed = False
            for key, value in meta.items():
                if (sha, key, _digest(value)) in acked:
                    continue
                if _tally(totals, "meta", json.dumps(value, default=str), names):
                    scrubbed[key] = scrub_value(value, names)
                    changed = True
            if fix and changed:
                c.execute(
                    text("UPDATE blob SET meta = CAST(:m AS jsonb) WHERE sha256 = :s"),
                    {"m": json.dumps(scrubbed), "s": sha},
                )
                fixed += 1
    return totals, fixed


def meta_findings(engine: Engine, names: Iterable[str] = ()) -> list[tuple[str, str, str, str, int]]:
    """Unacknowledged metadata findings: (sha256, filename, field, pattern label, count). Never the matched text."""
    names = tuple(names)
    found: list[tuple[str, str, str, str, int]] = []
    sql = """
        SELECT b.sha256, b.meta, (SELECT min(l.name) FROM location l WHERE l.sha256 = b.sha256) AS name
        FROM blob b WHERE b.meta <> '{}'::jsonb
    """
    with engine.connect() as c:
        acked = _acked(c)
        for sha, meta, name in c.execute(text(sql)):
            for key, value in meta.items():
                if (sha, key, _digest(value)) in acked:
                    continue
                _, counts = redact_counts(json.dumps(value, default=str), names)
                found.extend((sha, name or "?", str(key), label, n) for label, n in sorted(counts.items()))
    return sorted(found)


def acknowledge(engine: Engine, sha: str, field: str, note: str | None = None) -> bool:
    """Mark the CURRENT value of blob.meta[field] as reviewed and safe. Returns False if there is no such field."""
    with engine.begin() as c:
        row = c.execute(text("SELECT meta FROM blob WHERE sha256 = :s"), {"s": sha}).first()
        if row is None or field not in row.meta:
            return False
        c.execute(
            text(
                "INSERT INTO audit_ack (sha256, field, value_digest, note) VALUES (:s, :f, :d, :n) "
                "ON CONFLICT ON CONSTRAINT uq_audit_ack DO NOTHING"
            ),
            {"s": sha, "f": field, "d": _digest(row.meta[field]), "n": note},
        )
    return True


# Children first (foreign keys point at blob.sha256). Fixed statements: no interpolated identifiers.
_COUNT = {
    "audit_ack": "SELECT count(*) FROM audit_ack WHERE sha256 = :s",
    "blob_tag": "SELECT count(*) FROM blob_tag WHERE sha256 = :s",
    "classification": "SELECT count(*) FROM classification WHERE sha256 = :s",
    "scan_result": "SELECT count(*) FROM scan_result WHERE sha256 = :s",
    "location": "SELECT count(*) FROM location WHERE sha256 = :s",
    "blob": "SELECT count(*) FROM blob WHERE sha256 = :s",
}
_DELETE = {
    "audit_ack": "DELETE FROM audit_ack WHERE sha256 = :s",
    "blob_tag": "DELETE FROM blob_tag WHERE sha256 = :s",
    "classification": "DELETE FROM classification WHERE sha256 = :s",
    "scan_result": "DELETE FROM scan_result WHERE sha256 = :s",
    "location": "DELETE FROM location WHERE sha256 = :s",
    "blob": "DELETE FROM blob WHERE sha256 = :s",
}


def expunge(engine: Engine, sha: str, execute: bool = False) -> dict[str, int]:
    """Row counts per table that hold records of this blob; with execute=True, delete them (children first).

    Shared rows (tags, machines) are left alone. Files on disk are never touched.
    """
    with engine.begin() as c:
        counts = {table: int(c.execute(text(sql), {"s": sha}).scalar_one()) for table, sql in _COUNT.items()}
        if execute and counts["blob"]:
            for sql in _DELETE.values():
                c.execute(text(sql), {"s": sha})
    return counts

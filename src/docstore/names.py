"""Canonical restore filenames.

A blob can have many locations (duplicates found under different names). On restore, duplicates are pruned to one file
whose name is the user's `blob.clean_name` if set, otherwise the original name of the OLDEST location (earliest mtime,
then first indexed). Names are sanitized so they are valid on Windows/FAT32 as well as macOS/Linux. This is a
technical convenience (restorable, tidy names); original names stay in `location` untouched.
"""

import re
from pathlib import Path

from sqlalchemy import Engine, text

_ILLEGAL = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
MAX_NAME_CHARS = 200


def sanitize_filename(name: str, ext: str | None = None) -> str:
    """A filename valid on Windows, FAT32, macOS and Linux. Keeps the extension; never returns an empty name."""
    cleaned = re.sub(r"\s+", " ", name)  # tabs/newlines become spaces before illegal characters are replaced
    cleaned = _ILLEGAL.sub("_", cleaned).strip().rstrip(". ")
    path = Path(cleaned)
    stem, suffix = (path.stem, path.suffix) if path.suffix else (cleaned, "")
    if not suffix and ext:
        suffix = "." + ext.lstrip(".")
    stem = stem.rstrip(". ") or "unnamed"
    if stem.lower() in _RESERVED:
        stem = f"_{stem}"
    stem = stem[: max(1, MAX_NAME_CHARS - len(suffix))]
    return stem + suffix


def canonical_name(engine: Engine, sha: str) -> tuple[str, list[str]] | None:
    """(restore name, all original names oldest first) for a blob, or None if the blob is unknown."""
    with engine.connect() as c:
        blob = c.execute(text("SELECT clean_name, ext FROM blob WHERE sha256 = :s"), {"s": sha}).first()
        if blob is None:
            return None
        originals = [
            row.name
            for row in c.execute(
                text("SELECT name FROM location WHERE sha256 = :s ORDER BY mtime NULLS LAST, id"), {"s": sha}
            )
        ]
    chosen = blob.clean_name or (originals[0] if originals else sha)
    return sanitize_filename(chosen, blob.ext), originals


def set_clean_name(engine: Engine, sha: str, name: str | None) -> bool:
    """Set (or clear, with None) the user's canonical restore name. Returns False for an unknown blob."""
    value = sanitize_filename(name) if name else None
    with engine.begin() as c:
        result = c.execute(text("UPDATE blob SET clean_name = :n WHERE sha256 = :s"), {"n": value, "s": sha})
    return bool(result.rowcount)

"""Work queues derived from catalog state, so every stage is resumable and can lag behind indexing."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import Engine, text

KIND_PRIORITY = {"documents": 0, "images": 1, "audio": 2, "binaries": 3, "archives": 4, "video": 5, "other": 6}


@dataclass(frozen=True)
class PendingFile:
    sha256: str
    kind: str
    path: Path
    size: int
    mtime: float | None
    # model -> fingerprint of the rule that shaped its newest current classification ("" when no rule applied)
    done: Mapping[str, str] = field(default_factory=dict)

    @property
    def done_models(self) -> frozenset[str]:
        return frozenset(self.done)


def still_matches(item: PendingFile) -> bool:
    """True when the file on disk is still the one that was hashed (guards against edits since indexing)."""
    try:
        stat = item.path.stat()
    except OSError:
        return False
    return stat.st_size == item.size and (item.mtime is None or abs(stat.st_mtime - item.mtime) < 1.0)


def _rows(engine: Engine, sql: str, params: dict[str, object]) -> list[PendingFile]:
    with engine.connect() as connection:
        rows = connection.execute(text(sql), params).all()
    items = [
        PendingFile(
            sha256=row.sha256,
            kind=row.kind,
            path=Path(os.fsdecode(bytes(row.path_raw))),
            size=int(row.size_bytes),
            mtime=row.mtime.timestamp() if row.mtime else None,
            done=dict(getattr(row, "done", None) or {}),
        )
        for row in rows
    ]
    items.sort(key=lambda item: (KIND_PRIORITY.get(item.kind, 9), item.size))
    return items


def pending_scan(engine: Engine, machine: int, limit: int | None = None) -> list[PendingFile]:
    sql = """
        SELECT DISTINCT ON (l.sha256) l.sha256, b.kind, l.path_raw, l.size_bytes, l.mtime
        FROM location l JOIN blob b ON b.sha256 = l.sha256
        WHERE l.machine_id = :machine AND l.state <> 'excluded'
          AND NOT EXISTS (SELECT 1 FROM scan_result s WHERE s.sha256 = l.sha256 AND s.result IN ('ok', 'found'))
        ORDER BY l.sha256, l.id
    """
    items = _rows(engine, sql, {"machine": machine})
    return items[:limit] if limit else items


def pending_classification(
    engine: Engine, machine: int, prompt_version: str, rules_version: str, limit: int | None = None
) -> list[PendingFile]:
    """Non-empty blobs with a location here, with the models that already classified them at the current version."""
    sql = """
        SELECT DISTINCT ON (l.sha256) l.sha256, b.kind, l.path_raw, l.size_bytes, l.mtime,
          COALESCE((SELECT jsonb_object_agg(t.model, t.fp) FROM (
                      SELECT DISTINCT ON (c.model) c.model, COALESCE(c.raw ->> 'rule_fp', '') AS fp
                      FROM classification c
                      WHERE c.sha256 = l.sha256 AND (c.raw ->> 'error') IS NULL
                        AND c.prompt_version IN (:prompt_version, :rules_version)
                      ORDER BY c.model, c.created_at DESC, c.id DESC) t), '{}'::jsonb) AS done
        FROM location l JOIN blob b ON b.sha256 = l.sha256
        WHERE l.machine_id = :machine AND l.size_bytes > 0 AND l.state <> 'excluded'
        ORDER BY l.sha256, l.id
    """
    items = _rows(engine, sql, {"machine": machine, "prompt_version": prompt_version, "rules_version": rules_version})
    return items[:limit] if limit else items


def blobs_needing_retype(engine: Engine, machine: int, rules_version: int) -> list[PendingFile]:
    """Blobs typed under older kind rules with a live location here; landed blobs are skipped (kind is fixed)."""
    sql = """
        SELECT DISTINCT ON (l.sha256) l.sha256, b.kind, l.path_raw, l.size_bytes, l.mtime
        FROM location l JOIN blob b ON b.sha256 = l.sha256
        WHERE l.machine_id = :machine AND l.state <> 'excluded' AND b.kind_rules_version < :version
          AND NOT EXISTS (SELECT 1 FROM location x WHERE x.sha256 = l.sha256
                          AND x.state IN ('landed', 'backed_up', 'delete_eligible', 'deleted'))
        ORDER BY l.sha256, l.id
    """
    return _rows(engine, sql, {"machine": machine, "version": rules_version})

"""Catalog writes that need nothing but the database: blobs, agent-registered locations and path flags.

Kept free of the extraction, classification and malware dependencies so the agent API server stays small.
Never receives file content.
"""

from typing import Any

from sqlalchemy import ColumnElement, case, func, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from docstore.db.models import Blob, Location, PathFlag
from docstore.filetype import KIND_RULES_VERSION, FileType

DIR_KINDS = ("repo", "excluded_dir")


def upsert_blob(
    session: Session, sha: str, size: int, file_type: FileType, kind_rules_version: int = KIND_RULES_VERSION
) -> bool:
    """Insert the blob if unseen. Returns True when it is new. Version 0 marks a provisional, name-based type."""
    stmt = (
        insert(Blob)
        .values(
            sha256=sha,
            size_bytes=size,
            mime=file_type.mime,
            kind=file_type.kind,
            kind_rules_version=kind_rules_version,
            ext=file_type.ext,
        )
        .on_conflict_do_nothing(index_elements=["sha256"])
        .returning(Blob.sha256)
    )
    return session.execute(stmt).first() is not None


def upsert_remote_locations(session: Session, machine: int, rows: list[dict[str, Any]]) -> None:
    """Register files seen by an agent. Each row: sha256, path_raw (bytes), path (NFC text), name, size_bytes, mtime.

    Never reads the files: these locations are on another device. Existing rows keep their state when the content
    is unchanged; a changed file starts over at `hashed`.
    """
    if not rows:
        return
    stmt = insert(Location).values([{**row, "machine_id": machine, "state": "hashed"} for row in rows])
    session.execute(
        stmt.on_conflict_do_update(
            constraint="uq_location_machine_path",
            set_={
                "sha256": stmt.excluded.sha256,
                "size_bytes": stmt.excluded.size_bytes,
                "mtime": stmt.excluded.mtime,
                "state": case((Location.sha256 == stmt.excluded.sha256, Location.state), else_=stmt.excluded.state),
                "seen_at": func.now(),
            },
        )
    )


def upsert_remote_flag(
    session: Session, machine: int, path_raw: bytes, path: str, kind: str, rule: str, size: int, count: int
) -> None:
    stmt = insert(PathFlag).values(
        machine_id=machine, path_raw=path_raw, path=path, kind=kind, rule=rule, size_bytes=size, file_count=count
    )
    session.execute(
        stmt.on_conflict_do_update(
            constraint="uq_path_flag_machine_path",
            set_={
                "kind": stmt.excluded.kind,
                "rule": stmt.excluded.rule,
                "size_bytes": stmt.excluded.size_bytes,
                "file_count": stmt.excluded.file_count,
                "seen_at": func.now(),
            },
        )
    )


def exclude_remote(session: Session, machine: int, path_raw: bytes, path: str, kind: str) -> int:
    """Remote counterpart of `mark_excluded`: locations under a flagged path become `excluded` (never deleted)."""
    condition: ColumnElement[bool]
    if kind in DIR_KINDS:
        condition = func.starts_with(Location.path, path.rstrip("/") + "/")
    else:
        condition = Location.path_raw == path_raw
    result = session.execute(
        update(Location)
        .where(Location.machine_id == machine, condition, Location.state != "excluded")
        .values(state="excluded")
    )
    return int(getattr(result, "rowcount", 0) or 0)

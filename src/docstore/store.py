"""Catalog writes for the prototype pipeline. Idempotent: re-running over the same files adds nothing new.

Never receives file content: only hashes, paths, type facts, metadata, scan outcomes, and already-redacted model output.
"""

import os
import platform
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import ColumnElement, case, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from docstore.clam import ScanOutcome
from docstore.classify import PROMPT_VERSION, RULES_VERSION, ClassificationResult
from docstore.db.models import Blob, BlobTag, Classification, Location, Machine, PathFlag, ScanResult, Tag
from docstore.filetype import KIND_RULES_VERSION, FileType
from docstore.policy import Flag


def machine_id(session: Session, name: str) -> int:
    session.execute(
        insert(Machine).values(name=name, os=platform.system()).on_conflict_do_nothing(index_elements=["name"])
    )
    return session.execute(select(Machine.id).where(Machine.name == name)).scalar_one()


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


def set_meta_if_empty(session: Session, sha: str, meta: dict[str, Any]) -> None:
    if meta:
        session.execute(update(Blob).where(Blob.sha256 == sha, Blob.meta == text("'{}'::jsonb")).values(meta=meta))


def upsert_location(session: Session, sha: str, machine: int, path: Path, size: int, mtime: float, state: str) -> None:
    stmt = insert(Location).values(
        sha256=sha,
        machine_id=machine,
        path_raw=os.fsencode(path),
        path=unicodedata.normalize("NFC", str(path)),
        name=unicodedata.normalize("NFC", path.name),
        size_bytes=size,
        mtime=datetime.fromtimestamp(mtime, UTC),
        state=state,
    )
    session.execute(
        stmt.on_conflict_do_update(
            constraint="uq_location_machine_path",
            set_={
                "sha256": stmt.excluded.sha256,
                "size_bytes": stmt.excluded.size_bytes,
                "mtime": stmt.excluded.mtime,
                # Keep the existing state when the content is unchanged; a changed file starts over.
                "state": case((Location.sha256 == stmt.excluded.sha256, Location.state), else_=stmt.excluded.state),
                "seen_at": func.now(),
            },
        )
    )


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
    if kind in _DIR_KINDS:
        condition = func.starts_with(Location.path, path.rstrip("/") + "/")
    else:
        condition = Location.path_raw == path_raw
    result = session.execute(
        update(Location)
        .where(Location.machine_id == machine, condition, Location.state != "excluded")
        .values(state="excluded")
    )
    return int(getattr(result, "rowcount", 0) or 0)


def has_scan(session: Session, sha: str) -> bool:
    return session.execute(select(ScanResult.id).where(ScanResult.sha256 == sha).limit(1)).first() is not None


def add_scan(session: Session, sha: str, outcome: ScanOutcome) -> None:
    session.add(
        ScanResult(
            sha256=sha,
            engine="clamav",
            engine_version=outcome.engine_version,
            result=outcome.result,
            signature=outcome.signature,
        )
    )


def classified_models(session: Session, sha: str, prompt_versions: dict[str, str]) -> set[str]:
    """Models that already have a successful classification for this blob at the current prompt version."""
    rows = session.execute(
        text("SELECT model, prompt_version FROM classification WHERE sha256 = :sha AND (raw ->> 'error') IS NULL"),
        {"sha": sha},
    )
    return {model for model, version in rows if prompt_versions.get(model) == version}


def _tag_id(session: Session, name: str) -> int:
    session.execute(insert(Tag).values(name=name).on_conflict_do_nothing(index_elements=["name"]))
    return session.execute(select(Tag.id).where(Tag.name == name)).scalar_one()


def add_classification(session: Session, sha: str, result: ClassificationResult, prompt_version: str) -> None:
    session.add(
        Classification(
            sha256=sha,
            source=result.source,
            model=result.model,
            prompt_version=prompt_version,
            category=result.category,
            title=result.title,
            summary=result.summary,
            confidence=result.confidence,
            sensitive=result.sensitive,
            raw=result.raw,
        )
    )
    session.flush()
    for tag in result.tags:
        session.execute(
            insert(BlobTag)
            .values(sha256=sha, tag_id=_tag_id(session, tag), source=result.source, confidence=result.confidence)
            .on_conflict_do_nothing()
        )


_SENSITIVITY_CASE = """CASE
        WHEN x.h_sens IS NOT NULL THEN CASE WHEN x.h_sens THEN 'sensitive' ELSE 'none' END
        WHEN x.c_known THEN CASE WHEN x.c_true THEN 'sensitive' ELSE 'none' END
        WHEN x.o_true THEN 'sensitive'
        WHEN x.o_known THEN 'none'
        ELSE 'unknown' END"""

_SENSITIVITY_SQL = """
    WITH human AS (
      SELECT DISTINCT ON (sha256) sha256, sensitive FROM classification
      WHERE source = 'human' AND sensitive IS NOT NULL ORDER BY sha256, created_at DESC, id DESC),
    cur AS (
      SELECT sha256, bool_or(sensitive) AS any_true, bool_or(sensitive IS NOT NULL) AS any_known
      FROM classification
      WHERE source <> 'human' AND (raw ->> 'error') IS NULL AND prompt_version IN (:pv, :rv) GROUP BY sha256),
    old AS (
      SELECT sha256, bool_or(sensitive) AS any_true, bool_or(sensitive IS NOT NULL) AS any_known
      FROM classification
      WHERE source <> 'human' AND (raw ->> 'error') IS NULL AND prompt_version NOT IN (:pv, :rv) GROUP BY sha256)
    UPDATE blob SET sensitivity = {case}{stamp}
    FROM (
      SELECT b.sha256, h.sensitive AS h_sens, c.any_true AS c_true, c.any_known AS c_known,
             o.any_true AS o_true, o.any_known AS o_known
      FROM blob b LEFT JOIN human h ON h.sha256 = b.sha256
      LEFT JOIN cur c ON c.sha256 = b.sha256 LEFT JOIN old o ON o.sha256 = b.sha256
      {scope}
    ) x
    WHERE blob.sha256 = x.sha256{only_changed}
"""


def _versions() -> dict[str, str]:
    return {"pv": PROMPT_VERSION, "rv": RULES_VERSION}


def refresh_blob_state(session: Session, sha: str) -> None:
    """Derive one blob's sensitivity and stamp its classified_at. Touches only that blob.

    Order: newest human override; else current-version rows (any sensitive -> sensitive); else stale rows as a
    conservative placeholder until the blob is reclassified.
    """
    sql = _SENSITIVITY_SQL.format(
        case=_SENSITIVITY_CASE, stamp=", classified_at = now()", scope="WHERE b.sha256 = :sha", only_changed=""
    )
    session.execute(text(sql), {**_versions(), "sha": sha})


def reconcile_sensitivity(session: Session) -> int:
    """Recompute sensitivity for every blob under the current rules. Returns the number of blobs changed."""
    sql = _SENSITIVITY_SQL.format(
        case=_SENSITIVITY_CASE,
        stamp="",
        scope="",
        only_changed=f" AND blob.sensitivity IS DISTINCT FROM ({_SENSITIVITY_CASE})",
    )
    result = session.execute(text(sql), _versions())
    return int(getattr(result, "rowcount", 0) or 0)


_DIR_KINDS = ("repo", "excluded_dir")


def upsert_flag(session: Session, machine: int, flag: Flag) -> None:
    stmt = insert(PathFlag).values(
        machine_id=machine,
        path_raw=os.fsencode(flag.path),
        path=unicodedata.normalize("NFC", str(flag.path)),
        kind=flag.kind,
        rule=flag.rule,
        size_bytes=flag.size_bytes,
        file_count=flag.file_count,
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


def mark_excluded(session: Session, machine: int, flag: Flag) -> int:
    """Move already-indexed locations covered by a flag to state `excluded` (rows are never deleted)."""
    condition: ColumnElement[bool]
    if flag.kind in _DIR_KINDS:
        prefix = unicodedata.normalize("NFC", str(flag.path)).rstrip("/") + "/"
        condition = func.starts_with(Location.path, prefix)
    else:
        condition = Location.path_raw == os.fsencode(flag.path)
    result = session.execute(
        update(Location)
        .where(Location.machine_id == machine, condition, Location.state != "excluded")
        .values(state="excluded")
    )
    return int(getattr(result, "rowcount", 0) or 0)


def retype_blob(session: Session, sha: str, file_type: FileType) -> None:
    """Re-apply type detection to a blob typed under older rules (only before it lands)."""
    session.execute(
        update(Blob)
        .where(Blob.sha256 == sha)
        .values(mime=file_type.mime, kind=file_type.kind, ext=file_type.ext, kind_rules_version=KIND_RULES_VERSION)
    )

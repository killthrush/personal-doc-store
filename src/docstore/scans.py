"""Server side of agent scans: registers what an agent reports. Never touches the files themselves.

Paths arrive relative to the scanned root as base64 of their bytes; they are stored under `/` so that every
source tree has its own absolute-looking namespace (the source is a `machine` row, e.g. `spideroak-macbook`).
"""

import base64
import binascii
import re
import unicodedata
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from docstore import catalog
from docstore.db.models import Machine, Scan, ScanError
from docstore.filetype import provisional

SOURCE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,62}$")
SHA_PATTERN = re.compile(r"^[0-9a-f]{64}$")
FLAG_KINDS = ("credential", "emergency_kit", "repo", "excluded_dir", "excluded_file")


class ScanProblem(Exception):
    """Bad input or a scan that is not the caller's; the message is safe to show to the agent."""


def decode_path(encoded: str) -> tuple[bytes, str, str]:
    """(path_raw, NFC text, file name) for a root-relative path sent as base64."""
    try:
        rel = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ScanProblem("path is not valid base64") from error
    if not rel or rel.startswith(b"/") or b"\\" in rel or b"\0" in rel:
        raise ScanProblem("paths must be relative, use '/' separators and have no NUL bytes")
    if any(part in (b"", b".", b"..") for part in rel.split(b"/")):
        raise ScanProblem("paths may not contain empty, '.' or '..' parts")
    text = unicodedata.normalize("NFC", rel.decode("utf-8", errors="replace"))
    return b"/" + rel, "/" + text, text.rsplit("/", 1)[-1]


def _machine(session: Session, source: str, os_name: str) -> int:
    stmt = insert(Machine).values(name=source, os=os_name or None).on_conflict_do_nothing(index_elements=["name"])
    session.execute(stmt)
    return session.execute(select(Machine.id).where(Machine.name == source)).scalar_one()


def begin(engine: Engine, agent_id: int, agent_os: str, source: str, root: str) -> int:
    if not SOURCE_PATTERN.fullmatch(source):
        raise ScanProblem("source names are lowercase letters, digits and . _ : - (max 63 characters)")
    with Session(engine) as session, session.begin():
        scan = Scan(agent_id=agent_id, machine_id=_machine(session, source, agent_os), root=root[:500])
        session.add(scan)
        session.flush()
        return scan.id


def _own(session: Session, scan_id: int, agent_id: int) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None or scan.agent_id != agent_id:
        raise ScanProblem("no such scan")
    if scan.finished_at is not None:
        raise ScanProblem("scan already ended")
    return scan


def add_files(engine: Engine, agent_id: int, scan_id: int, files: list[dict[str, Any]]) -> int:
    rows: dict[bytes, dict[str, Any]] = {}
    blobs: dict[str, tuple[int, str]] = {}
    for item in files:
        sha = str(item["sha256"])
        if not SHA_PATTERN.fullmatch(sha):
            raise ScanProblem("sha256 must be 64 lowercase hex characters")
        size = int(item["size"])
        if size < 0:
            raise ScanProblem("size cannot be negative")
        path_raw, path, name = decode_path(item["path"])
        mtime = datetime.fromtimestamp(float(item["mtime"]), UTC) if item.get("mtime") is not None else None
        rows[path_raw] = {
            "sha256": sha,
            "path_raw": path_raw,
            "path": path,
            "name": name,
            "size_bytes": size,
            "mtime": mtime,
        }
        blobs.setdefault(sha, (size, name))
    with Session(engine) as session, session.begin():
        scan = _own(session, scan_id, agent_id)
        for sha, (size, name) in blobs.items():
            catalog.upsert_blob(session, sha, size, provisional(name), kind_rules_version=0)
        catalog.upsert_remote_locations(session, scan.machine_id, list(rows.values()))
        scan.files_registered += len(rows)
        scan.bytes_registered += sum(row["size_bytes"] for row in rows.values())
    return len(rows)


def add_flags(engine: Engine, agent_id: int, scan_id: int, flags: list[dict[str, Any]]) -> int:
    with Session(engine) as session, session.begin():
        scan = _own(session, scan_id, agent_id)
        for item in flags:
            if item["kind"] not in FLAG_KINDS:
                raise ScanProblem("unknown flag kind")
            path_raw, path, _ = decode_path(item["path"])
            catalog.upsert_remote_flag(
                session,
                scan.machine_id,
                path_raw,
                path,
                item["kind"],
                str(item["rule"])[:200],
                max(int(item["size_bytes"]), 0),
                max(int(item["file_count"]), 0),
            )
            catalog.exclude_remote(session, scan.machine_id, path_raw, path, item["kind"])
        scan.flags_registered += len(flags)
    return len(flags)


def add_errors(engine: Engine, agent_id: int, scan_id: int, errors: list[dict[str, Any]]) -> int:
    with Session(engine) as session, session.begin():
        scan = _own(session, scan_id, agent_id)
        for item in errors:
            _, path, _ = decode_path(item["path"])
            session.add(ScanError(scan_id=scan.id, path=path, reason=str(item["reason"])[:300]))
        scan.errors_registered += len(errors)
    return len(errors)


def end(engine: Engine, agent_id: int, scan_id: int, complete: bool) -> Scan:
    with Session(engine) as session, session.begin():
        _own(session, scan_id, agent_id)
        session.execute(update(Scan).where(Scan.id == scan_id).values(finished_at=datetime.now(UTC), complete=complete))
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        session.expunge(scan)
        return scan

"""Index stage: parallel hashing and cataloging. Incremental: files whose size and mtime are unchanged are skipped.

Hashing runs in a thread pool (hashlib releases the GIL); all database writes happen on the calling thread.
"""

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import batched
from pathlib import Path

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from docstore import catalog, store
from docstore.db.models import Location
from docstore.filetype import detect
from docstore.hashing import sha256_file

MTIME_TOLERANCE_S = 1.0


class FileChangedError(Exception):
    """The file changed while it was being hashed."""


@dataclass(frozen=True)
class HashResult:
    path: Path
    sha256: str | None = None
    size: int = 0
    mtime: float = 0.0
    error: str | None = None


@dataclass
class IndexStats:
    seen: int = 0
    skipped: int = 0
    hashed: int = 0
    new_blobs: int = 0
    errors: int = 0
    bytes_hashed: int = 0


def _hash_one(path: Path) -> HashResult:
    try:
        before = path.stat()
        sha, size = sha256_file(path)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or size != after.st_size:
            raise FileChangedError
        return HashResult(path, sha, size, after.st_mtime)
    except Exception as error:  # noqa: BLE001 - one unreadable file must not stop the run
        return HashResult(path, error=type(error).__name__)


def _known(session: Session, machine: int) -> dict[bytes, tuple[int, float | None, str]]:
    rows = session.execute(
        select(Location.path_raw, Location.size_bytes, Location.mtime, Location.sha256).where(
            Location.machine_id == machine
        )
    )
    return {raw: (size, mtime.timestamp() if mtime else None, sha) for raw, size, mtime, sha in rows}


def _unchanged(path: Path, known: dict[bytes, tuple[int, float | None, str]]) -> bool:
    entry = known.get(os.fsencode(path))
    if entry is None or entry[1] is None:
        return False
    try:
        stat = path.stat()
    except OSError:
        return False
    return stat.st_size == entry[0] and abs(stat.st_mtime - entry[1]) < MTIME_TOLERANCE_S


def index_files(
    engine: Engine,
    machine_name: str,
    files: list[Path],
    workers: int = 8,
    rehash: bool = False,
    batch: int = 200,
    on_progress: Callable[[IndexStats], None] | None = None,
) -> IndexStats:
    stats = IndexStats()
    with Session(engine) as session:
        machine = store.machine_id(session, machine_name)
        session.commit()
        known = {} if rehash else _known(session, machine)
    todo: list[Path] = []
    for path in files:
        stats.seen += 1
        if _unchanged(path, known):
            stats.skipped += 1
        else:
            todo.append(path)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for chunk in batched(todo, batch, strict=False):
            results = list(pool.map(_hash_one, chunk))
            with Session(engine) as session:
                for result in results:
                    if result.error or result.sha256 is None:
                        stats.errors += 1
                        continue
                    file_type = detect(result.path)
                    if catalog.upsert_blob(session, result.sha256, result.size, file_type):
                        stats.new_blobs += 1
                    store.upsert_location(
                        session, result.sha256, machine, result.path, result.size, result.mtime, "hashed"
                    )
                    stats.hashed += 1
                    stats.bytes_hashed += result.size
                session.commit()
            if on_progress:
                on_progress(stats)
    return stats

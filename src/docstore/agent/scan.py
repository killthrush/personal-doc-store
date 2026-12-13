"""Scan a folder: apply the index policy, hash every kept file in place, and register it with the server.

Only names, sizes, times and SHA-256 hashes leave this machine, never file contents. Nothing here writes to, moves
or deletes anything under the scanned folder. A small local cache (path -> size, mtime, hash) makes re-scans fast.
Standard library only.
"""

import base64
import hashlib
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from docstore.agent import config
from docstore.agent.client import Client
from docstore.policy import Policy, load_policy, walk

BATCH = 200
WORKERS = 4
CHUNK = 1024 * 1024


def encode_path(path: Path, root: Path) -> str:
    """Root-relative path with '/' separators, as base64 of its UTF-8 bytes (undecodable bytes are preserved)."""
    rel = "/".join(path.relative_to(root).parts)
    try:
        raw = rel.encode("utf-8")
    except UnicodeEncodeError:
        raw = rel.encode("utf-8", "surrogateescape")
    return base64.b64encode(raw).decode("ascii")


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


class Cache:
    """path -> (size, mtime_ns, sha256), per source, so unchanged files are not re-read."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS hashes (source TEXT, path TEXT, size INTEGER, mtime_ns INTEGER, sha TEXT,"
            " PRIMARY KEY (source, path))"
        )

    def get(self, source: str, path: str, size: int, mtime_ns: int) -> str | None:
        with self.lock:
            row = self.db.execute(
                "SELECT size, mtime_ns, sha FROM hashes WHERE source = ? AND path = ?", (source, path)
            ).fetchone()
        return str(row[2]) if row and row[0] == size and row[1] == mtime_ns else None

    def put(self, source: str, path: str, size: int, mtime_ns: int, sha: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO hashes VALUES (?, ?, ?, ?, ?)", (source, path, size, mtime_ns, sha))

    def commit(self) -> None:
        with self.lock:
            self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()


def _chunks[T](items: list[T], size: int) -> Iterator[list[T]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def run_scan(
    client: Client, rules: dict[str, list[str]], root: Path, source: str, cache_path: Path | None = None
) -> int:
    root = root.resolve()
    if not root.is_dir():
        print(f"error: {root} is not a folder", file=sys.stderr)
        return 1
    policy: Policy = load_policy(rules)
    print(f"walking {root} ...", file=sys.stderr)
    found = walk(root, policy)
    print(f"{len(found.files)} files to hash, {len(found.flags)} paths held out by the policy", file=sys.stderr)

    scan_id = client.scan_begin(source, str(root))
    for flag_group in _chunks(found.flags, BATCH):
        client.scan_flags(
            scan_id,
            [
                {
                    "path": encode_path(f.path, root),
                    "kind": f.kind,
                    "rule": f.rule,
                    "size_bytes": f.size_bytes,
                    "file_count": f.file_count,
                }
                for f in flag_group
            ],
        )

    cache = Cache(cache_path or config.config_path().parent / "scan-cache.sqlite")
    done = total_bytes = reused = 0
    errors: list[dict[str, str]] = []
    complete = False
    started = time.monotonic()

    def one(path: Path) -> tuple[dict[str, Any], str, int, bool] | tuple[str, str]:
        key = "/".join(path.relative_to(root).parts)
        try:
            info = path.stat()
            sha = cache.get(source, key, info.st_size, info.st_mtime_ns)
            hit = sha is not None
            if sha is None:
                sha = hash_file(path)
            item = {"path": encode_path(path, root), "size": info.st_size, "mtime": info.st_mtime, "sha256": sha}
            return item, key, info.st_mtime_ns, hit
        except OSError as error:
            return encode_path(path, root), f"{type(error).__name__}: {error.strerror or error}"

    try:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for file_group in _chunks(found.files, BATCH):
                batch: list[dict[str, Any]] = []
                for outcome in pool.map(one, file_group):
                    if len(outcome) == 2:
                        errors.append({"path": outcome[0], "reason": outcome[1]})
                        continue
                    item, key, mtime_ns, hit = outcome
                    if hit:
                        reused += 1
                    else:
                        cache.put(source, key, item["size"], mtime_ns, item["sha256"])
                    batch.append(item)
                if batch:
                    client.scan_files(scan_id, batch)
                    cache.commit()
                done += len(file_group)
                total_bytes += sum(item["size"] for item in batch)
                rate = total_bytes / max(time.monotonic() - started, 1e-6) / 1e6
                print(
                    f"  {done}/{len(found.files)} files, {total_bytes / 1e9:.2f} GB, {rate:.0f} MB/s", file=sys.stderr
                )
        complete = True
    except KeyboardInterrupt:
        print("interrupted: the scan is recorded as incomplete", file=sys.stderr)
    finally:
        for error_group in _chunks(errors, BATCH):
            client.scan_errors(scan_id, error_group)
        cache.close()
        summary = client.scan_end(scan_id, complete)
    print(
        f"scan {'complete' if summary['complete'] else 'INCOMPLETE'}: {summary['files']} files registered "
        f"({summary['bytes'] / 1e9:.2f} GB), {summary['flags']} held out, {summary['errors']} unreadable, "
        f"{reused} reused from cache",
        file=sys.stderr if not complete else sys.stdout,
    )
    return 0 if complete and not summary["errors"] else 2

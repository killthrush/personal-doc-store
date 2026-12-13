"""Per-source accounting over two scanned trees."""

import base64
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine

from docstore import accounting, agent_registry, scans

pytestmark = pytest.mark.integration


@pytest.fixture
def engine(migrated_url: str) -> Iterator[Engine]:
    engine = create_engine(migrated_url)
    yield engine
    engine.dispose()


def _b64(path: str) -> str:
    return base64.b64encode(path.encode()).decode()


def _file(path: str, sha: str, size: int) -> dict[str, object]:
    return {"path": _b64(path), "size": size, "mtime": 1.0, "sha256": sha * 64}


def _agent(engine: Engine) -> int:
    code, _ = agent_registry.create_enrollment(engine, "bradbury")
    result = agent_registry.exchange_code(engine, code, "", "")
    assert result is not None
    info = agent_registry.authenticate(engine, result[1])
    assert info is not None
    return info.id


def test_report_covers_counts_overlap_held_out_errors_and_expectations(engine: Engine) -> None:
    agent = _agent(engine)
    first = scans.begin(engine, agent, "Windows 11", "tree-a", "D:/archive/a")
    scans.add_files(engine, agent, first, [_file("x/one.txt", "a", 100), _file("x/copy.txt", "a", 100)])
    scans.add_files(engine, agent, first, [_file("y/two.txt", "b", 50)])
    scans.add_flags(
        engine,
        agent,
        first,
        [{"path": _b64("node_modules"), "kind": "excluded_dir", "rule": "dir:x", "size_bytes": 10, "file_count": 4}],
    )
    scans.add_errors(engine, agent, first, [{"path": _b64("y/locked.bin"), "reason": "PermissionError: denied"}])
    scans.end(engine, agent, first, complete=True)
    second = scans.begin(engine, agent, "Windows 11", "tree-b", "D:/archive/b")
    scans.add_files(engine, agent, second, [_file("z/two.txt", "b", 50), _file("z/new.txt", "c", 7)])
    scans.end(engine, agent, second, complete=False)

    text = "\n".join(accounting.source_lines(engine, "tree-a", expect_files=8, expect_bytes=200))
    assert "in the catalog: 3 files" in text
    assert "distinct contents: 2" in text and "extra copies inside this tree: 1 files" in text
    assert "also found in another source: 1 of 2" in text  # 'b' is in tree-b too
    assert "ONLY in this source: 1" in text
    assert "held out by the policy (not hashed, not copied): 4 files" in text
    assert "unreadable in the latest scan: 1" in text and "y/locked.bin" in text
    assert "accounted for: 8 files in total" in text
    assert "difference +0" in text
    assert "evidence, not a verdict" in text

    partial = "\n".join(accounting.source_lines(engine, "tree-b"))
    assert "NO COMPLETE SCAN YET" in partial
    assert accounting.source_lines(engine, "nope")[0].startswith("no scanned sources named 'nope'")

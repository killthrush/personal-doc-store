"""Index, dupes and audit against a real scratch Postgres (no Ollama needed)."""

import os
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from docstore import store
from docstore.audit import audit
from docstore.index import index_files
from docstore.report import dupes_lines
from docstore.scan import list_files


def _make_tree(root: Path) -> None:
    (root / "a").mkdir(parents=True)
    (root / "b").mkdir()
    (root / "a" / "one.txt").write_text("same content")
    (root / "b" / "copy of one.txt").write_text("same content")
    (root / "b" / "other.txt").write_text("different")
    (root / "empty.txt").write_bytes(b"")


@pytest.mark.integration
def test_index_dedupes_is_incremental_and_keeps_state(migrated_url: str, tmp_path: Path) -> None:
    engine = create_engine(migrated_url)
    _make_tree(tmp_path)
    files = list_files(tmp_path)

    first = index_files(engine, "testbox", files, workers=4)
    assert (first.hashed, first.skipped, first.errors) == (4, 0, 0)
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM blob")).scalar_one() == 3  # two identical files share a blob
        assert c.execute(text("SELECT count(*) FROM location")).scalar_one() == 4

    second = index_files(engine, "testbox", files, workers=4)
    assert (second.hashed, second.skipped) == (0, 4)

    with engine.begin() as c:
        c.execute(text("UPDATE location SET state = 'classified'"))
    index_files(engine, "testbox", files, rehash=True)
    with engine.connect() as c:
        states = {row[0] for row in c.execute(text("SELECT state FROM location"))}
    assert states == {"classified"}  # unchanged content must not regress state

    lines = dupes_lines(engine)
    assert "duplicate groups: 1, extra copies: 1" in lines[0]
    assert any("copy of one.txt" in line for line in lines)  # zero-byte file is not reported as a duplicate group
    assert not any("empty.txt" in line for line in lines)


@pytest.mark.integration
def test_changed_file_is_rehashed_and_state_resets(migrated_url: str, tmp_path: Path) -> None:
    engine = create_engine(migrated_url)
    path = tmp_path / "f.txt"
    path.write_text("v1")
    index_files(engine, "testbox", [path])
    with engine.begin() as c:
        c.execute(text("UPDATE location SET state = 'classified'"))
    path.write_text("version two")
    os.utime(path, (time.time() + 10, time.time() + 10))
    stats = index_files(engine, "testbox", [path])
    assert stats.hashed == 1
    with engine.connect() as c:
        assert c.execute(text("SELECT state FROM location")).scalar_one() == "hashed"
        assert c.execute(text("SELECT count(*) FROM blob")).scalar_one() == 2  # catalog is append-only


@pytest.mark.integration
def test_audit_reports_counts_only_and_fix_scrubs(migrated_url: str) -> None:
    engine = create_engine(migrated_url)
    sha = "a" * 64
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO blob (sha256, size_bytes, kind, kind_rules_version, ext) "
                "VALUES (:s, 1, 'documents', 1, 'txt')"
            ),
            {"s": sha},
        )
        c.execute(
            text(
                "INSERT INTO classification (sha256, source, model, prompt_version, category, title, summary, raw) "
                "VALUES (:s, 'ollama', 'm', 'v2', 'other', 'Letter to Jane', 'Mail jane@example.com about Jane', '{}')"
            ),
            {"s": sha},
        )
    totals, fixed = audit(engine, names=("jane",))
    assert totals["title:name"] == 1 and totals["summary:email"] == 1 and totals["summary:name"] == 1
    assert fixed == 0
    totals, fixed = audit(engine, names=("jane",), fix=True)
    assert fixed == 1
    totals, _ = audit(engine, names=("jane",))
    assert not totals
    assert all(isinstance(key, str) and "jane" not in key.lower() for key in totals)


@pytest.mark.integration
def test_machine_id_is_stable(migrated_url: str) -> None:
    from sqlalchemy.orm import Session

    engine = create_engine(migrated_url)
    with Session(engine) as session:
        first = store.machine_id(session, "box")
        assert store.machine_id(session, "box") == first


@pytest.mark.integration
def test_flags_mark_existing_locations_excluded_and_skip_queues(migrated_url: str, tmp_path: Path) -> None:
    from sqlalchemy.orm import Session

    from docstore.pending import pending_classification, pending_scan
    from docstore.policy import Flag
    from docstore.report import flag_lines

    engine = create_engine(migrated_url)
    (tmp_path / "repo" / "src").mkdir(parents=True)
    (tmp_path / "repo" / "src" / "a.txt").write_text("alpha")
    (tmp_path / "keep.txt").write_text("beta")
    (tmp_path / "id_rsa").write_text("secret-ish")
    index_files(engine, "testbox", list_files(tmp_path))
    with Session(engine) as session:
        machine = store.machine_id(session, "testbox")
        flags = [Flag(tmp_path / "repo", "repo", "git", 5, 1), Flag(tmp_path / "id_rsa", "credential", "name", 10)]
        moved = 0
        for flag in flags:
            store.upsert_flag(session, machine, flag)
            store.upsert_flag(session, machine, flag)  # idempotent
            moved += store.mark_excluded(session, machine, flag)
        session.commit()
    assert moved == 2
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM path_flag")).scalar_one() == 2
        assert c.execute(text("SELECT count(*) FROM location WHERE state = 'excluded'")).scalar_one() == 2
    assert [item.path.name for item in pending_scan(engine, machine)] == ["keep.txt"]
    assert [item.path.name for item in pending_classification(engine, machine, "v2", "rules-v2")] == ["keep.txt"]
    text_out = "\n".join(flag_lines(engine))
    assert "id_rsa" in text_out and "repo" in text_out


def _blob(c, sha: str) -> None:  # type: ignore[no-untyped-def]
    c.execute(
        text(
            "INSERT INTO blob (sha256, size_bytes, kind, kind_rules_version, ext) VALUES (:s, 1, 'documents', 1, 'txt')"
        ),
        {"s": sha},
    )


def _row(c, sha, source, model, version, category, sensitive, confidence=0.9, error=False, age=0):  # type: ignore[no-untyped-def]
    c.execute(
        text(
            "INSERT INTO classification (sha256, source, model, prompt_version, category, sensitive, confidence, raw,"
            " created_at) VALUES (:s, :src, :m, :v, :c, :sens, :conf, CAST(:raw AS jsonb),"
            " now() - make_interval(secs => :age))"
        ),
        {
            "s": sha,
            "src": source,
            "m": model,
            "v": version,
            "c": category,
            "sens": sensitive,
            "conf": confidence,
            "raw": '{"error": "X"}' if error else "{}",
            "age": age,
        },
    )


@pytest.mark.integration
def test_current_classification_precedence_and_sensitivity(migrated_url: str) -> None:
    from sqlalchemy.orm import Session

    engine = create_engine(migrated_url)
    a, b, c_, d = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
    with engine.begin() as c:
        for sha in (a, b, c_, d):
            _blob(c, sha)
        # a: stale v1 says sensitive CV, current v2 says CV not sensitive -> current wins, not sensitive
        _row(c, a, "ollama", "gemma3:12b", "v1", "employment", True, age=100)
        _row(c, a, "ollama", "gemma3:12b", "v2", "cv", False, age=10)
        _row(c, a, "ollama", "qwen3:14b", "v2", "software", False, age=5)  # non-primary model never wins
        # b: human override beats a newer current row, in category and sensitivity
        _row(c, b, "ollama", "gemma3:12b", "v2", "other", False, age=10)
        _row(c, b, "human", "human", "-", "medical", True, age=50)
        # c: only a stale sensitive row -> provisional sensitive, no current classification
        _row(c, c_, "ollama", "gemma3:12b", "v1", "financial", True)
        # d: current row errored -> not eligible
        _row(c, d, "ollama", "gemma3:12b", "v2", "tax", True, error=True)
    with Session(engine) as session:
        store.reconcile_sensitivity(session)
        session.commit()
    with engine.connect() as c:
        rows = c.execute(text("SELECT sha256, category, source FROM current_classification"))
        current = {r[0]: (r[1], r[2]) for r in rows}
        sens = {r[0]: r[1] for r in c.execute(text("SELECT sha256, sensitivity FROM blob"))}
    assert current[a] == ("cv", "ollama")
    assert current[b] == ("medical", "human")
    assert c_ not in current and d not in current
    assert sens == {a: "none", b: "sensitive", c_: "sensitive", d: "unknown"}


@pytest.mark.integration
def test_view_matches_code_versions(migrated_url: str) -> None:
    """Fails when PROMPT_VERSION / RULES_VERSION / primary model change without a migration recreating the view."""
    from docstore.classify import PROMPT_VERSION, RULES_VERSION
    from docstore.db.views import PRIMARY_MODEL

    engine = create_engine(migrated_url)
    with engine.connect() as c:
        definition = c.execute(text("SELECT pg_get_viewdef('current_classification'::regclass)")).scalar_one()
    for expected in (PROMPT_VERSION, RULES_VERSION, PRIMARY_MODEL):
        assert f"'{expected}'" in definition


@pytest.mark.integration
def test_refresh_blob_state_touches_only_its_own_blob(migrated_url: str) -> None:
    """Regression: a per-blob refresh once overwrote sensitivity and classified_at on every blob."""
    from sqlalchemy.orm import Session

    engine = create_engine(migrated_url)
    mine, other = "e" * 64, "f" * 64
    with engine.begin() as c:
        for sha in (mine, other):
            _blob(c, sha)
        _row(c, mine, "ollama", "gemma3:12b", "v2", "tax", True)
        c.execute(text("UPDATE blob SET sensitivity = 'none', classified_at = NULL WHERE sha256 = :s"), {"s": other})
    with Session(engine) as session:
        store.refresh_blob_state(session, mine)
        session.commit()
    with engine.connect() as c:
        rows = {r[0]: (r[1], r[2]) for r in c.execute(text("SELECT sha256, sensitivity, classified_at FROM blob"))}
    assert rows[mine][0] == "sensitive" and rows[mine][1] is not None
    assert rows[other] == ("none", None)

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


@pytest.mark.integration
def test_rules_table_round_trip_and_pending_fingerprints(migrated_url: str, tmp_path: Path) -> None:
    from sqlalchemy.orm import Session

    from docstore.pending import pending_classification
    from docstore.rules import ContextRule, add_rule, load_rules, set_enabled

    engine = create_engine(migrated_url)
    first = add_rule(engine, ContextRule("Suno", kind="images", allow=("suno-artwork", "other"), hint="h"), "why")
    second = add_rule(engine, ContextRule("x", kind="audio", category="podcast", priority=10))
    assert [rule.id for rule in load_rules(engine)] == [second, first]  # priority order
    assert load_rules(engine)[1].path_contains == "suno" and load_rules(engine)[1].allow == ("suno-artwork", "other")
    assert set_enabled(engine, first, False) and [rule.id for rule in load_rules(engine)] == [second]
    with pytest.raises(ValueError):
        add_rule(engine, ContextRule("x", allow=("bogus",)))

    path = tmp_path / "doc.txt"
    path.write_text("hello")
    index_files(engine, "testbox", [path])
    with Session(engine) as session:
        machine = store.machine_id(session, "testbox")
    sha = engine.connect().execute(text("SELECT sha256 FROM blob")).scalar_one()
    with engine.begin() as c:
        _row(c, sha, "ollama", "gemma3:12b", "v2", "writing", False)
        c.execute(text('UPDATE classification SET raw = \'{"rule_fp": "abc123"}\'::jsonb'))
    (item,) = pending_classification(engine, machine, "v2", "rules-v2")
    assert dict(item.done) == {"gemma3:12b": "abc123"}


def _blob_with_meta(c, sha: str, meta: str) -> None:  # type: ignore[no-untyped-def]
    c.execute(
        text(
            "INSERT INTO blob (sha256, size_bytes, kind, kind_rules_version, ext, meta) "
            "VALUES (:s, 1, 'documents', 2, 'pdf', CAST(:m AS jsonb))"
        ),
        {"s": sha, "m": meta},
    )


@pytest.mark.integration
def test_audit_ack_binds_to_value_and_fix_scrubs_metadata(migrated_url: str) -> None:
    from docstore.audit import acknowledge, meta_findings

    engine = create_engine(migrated_url)
    sha = "1" * 64
    with engine.begin() as c:
        _blob_with_meta(c, sha, '{"pdf_title": "ABCD-1234-EFGH-5678", "pages": 3}')
    assert [(f[0], f[2], f[3]) for f in meta_findings(engine)] == [(sha, "pdf_title", "key")]
    totals, _ = audit(engine)
    assert totals["meta:key"] == 1

    assert acknowledge(engine, sha, "pdf_title", "reviewed")
    assert not acknowledge(engine, sha, "no_such_field")
    assert meta_findings(engine) == [] and not audit(engine)[0]

    with engine.begin() as c:  # the value changes: the old acknowledgement no longer applies
        c.execute(text("""UPDATE blob SET meta = '{"pdf_title": "WXYZ-9876-QRST-5432"}'::jsonb"""))
    assert len(meta_findings(engine)) == 1

    _, fixed = audit(engine, fix=True)
    assert fixed == 1
    assert not audit(engine)[0]
    with engine.connect() as c:
        title = c.execute(text("SELECT meta ->> 'pdf_title' FROM blob")).scalar_one()
    assert title == "[key]"


@pytest.mark.integration
def test_expunge_is_dry_run_by_default_and_removes_only_that_blob(migrated_url: str, tmp_path: Path) -> None:
    from docstore.audit import acknowledge, expunge

    engine = create_engine(migrated_url)
    (tmp_path / "a.txt").write_text("alpha content")
    (tmp_path / "b.txt").write_text("beta content")
    index_files(engine, "testbox", list_files(tmp_path))
    with engine.connect() as c:
        shas = {r[0]: r[1] for r in c.execute(text("SELECT l.name, l.sha256 FROM location l"))}
    gone, kept = shas["a.txt"], shas["b.txt"]
    with engine.begin() as c:
        c.execute(text('UPDATE blob SET meta = \'{"k": "v"}\'::jsonb'))
        _row(c, gone, "ollama", "gemma3:12b", "v2", "writing", False)
        _row(c, kept, "ollama", "gemma3:12b", "v2", "writing", False)
        c.execute(text("INSERT INTO tag (name) VALUES ('shared')"))
        c.execute(text("INSERT INTO blob_tag (sha256, tag_id, source) SELECT :s, id, 'ollama' FROM tag"), {"s": gone})
    assert acknowledge(engine, gone, "k")

    counts = expunge(engine, gone)  # dry run
    assert counts["blob"] == counts["location"] == counts["classification"] == counts["audit_ack"] == 1
    assert counts["blob_tag"] == 1
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM blob")).scalar_one() == 2

    expunge(engine, gone, execute=True)
    with engine.connect() as c:
        assert [r[0] for r in c.execute(text("SELECT sha256 FROM blob"))] == [kept]
        assert c.execute(text("SELECT count(*) FROM location WHERE sha256 = :s"), {"s": gone}).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM classification WHERE sha256 = :s"), {"s": gone}).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM classification WHERE sha256 = :s"), {"s": kept}).scalar_one() == 1
        assert c.execute(text("SELECT count(*) FROM tag")).scalar_one() == 1  # shared tag survives
    assert expunge(engine, "0" * 64)["blob"] == 0  # unknown blob


@pytest.mark.integration
def test_canonical_name_is_oldest_duplicate_with_override(migrated_url: str, tmp_path: Path) -> None:
    from docstore.names import canonical_name, set_clean_name

    engine = create_engine(migrated_url)
    newer, older = tmp_path / "newer copy?.pdf", tmp_path / "Original Lease.pdf"
    for path in (newer, older):
        path.write_text("identical bytes")
    os.utime(older, (1_500_000_000, 1_500_000_000))
    os.utime(newer, (1_700_000_000, 1_700_000_000))
    index_files(engine, "testbox", [newer, older])
    with engine.connect() as c:
        sha = c.execute(text("SELECT sha256 FROM blob")).scalar_one()
    name, originals = canonical_name(engine, sha)  # type: ignore[misc]
    assert name == "Original Lease.pdf" and originals == ["Original Lease.pdf", "newer copy?.pdf"]

    assert set_clean_name(engine, sha, "Lease: 2024/final*")
    assert canonical_name(engine, sha)[0] == "Lease_ 2024_final_.pdf"  # type: ignore[index]  # ext restored
    assert set_clean_name(engine, sha, None)
    assert canonical_name(engine, sha)[0] == "Original Lease.pdf"  # type: ignore[index]
    assert not set_clean_name(engine, "9" * 64, "x") and canonical_name(engine, "9" * 64) is None

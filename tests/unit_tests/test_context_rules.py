from pathlib import Path

import pytest
from typer.testing import CliRunner

from docstore.classify import CATEGORIES, SYSTEM_PROMPT, classify_audio
from docstore.cli import app
from docstore.context import build_context, clear_cache
from docstore.redact import redact, redact_counts
from docstore.rules import ContextRule, match_rule, rules_from_toml, validate

SUNO_AUDIO = ContextRule("suno", kind="audio", category="suno-music")
SUNO_IMAGES = ContextRule("suno", kind="images", allow=("suno-artwork", "screenshot"), hint="cover art")


@pytest.mark.unit
def test_match_rule_by_directory_kind_and_priority() -> None:
    rules = [SUNO_AUDIO, SUNO_IMAGES]
    assert match_rule(rules, "audio", "Downloads/Suno Songs/track.wav") == SUNO_AUDIO
    assert match_rule(rules, "images", "Downloads/suno/cover.png") == SUNO_IMAGES
    assert match_rule(rules, "audio", "Downloads/music/track.wav") is None
    assert match_rule(rules, "audio", "Downloads/suno") is None  # a file named suno is not in a suno folder
    first, second = ContextRule("a", category="x"), ContextRule("a", category="y")
    assert match_rule([first, second], "audio", "a/f.wav") == first


@pytest.mark.unit
def test_fingerprint_tracks_behavior_not_location() -> None:
    base = ContextRule("suno", allow=("a", "b"), hint="h")
    assert base.fingerprint == ContextRule("elsewhere", kind="images", allow=("b", "a"), hint="h").fingerprint
    assert base.fingerprint != ContextRule("suno", allow=("a",), hint="h").fingerprint
    assert base.fingerprint != ContextRule("suno", allow=("a", "b"), hint="other").fingerprint


@pytest.mark.unit
def test_validate_rejects_typos_and_empty_rules() -> None:
    validate(SUNO_IMAGES)
    for bad in (
        ContextRule("x", allow=("not-a-category",)),
        ContextRule("x", category="nope"),
        ContextRule("x", kind="pictures", hint="h"),
        ContextRule("x"),
        ContextRule("  ", hint="h"),
    ):
        with pytest.raises(ValueError):
            validate(bad)


@pytest.mark.unit
def test_example_rules_file_parses_and_is_valid() -> None:
    example = Path(__file__).resolve().parents[2] / "config" / "context_rules.example.toml"
    rules = rules_from_toml(example)
    assert rules and rules[1].allow == ("receipt", "screenshot", "other")


@pytest.mark.unit
def test_audio_rules_classification() -> None:
    forced = classify_audio({}, ContextRule("suno", category="suno-music"))
    assert (forced.category, forced.source, forced.sensitive) == ("suno-music", "rules", False)
    assert classify_audio({"tag_genre": "Podcast"}, None).category == "podcast"
    assert classify_audio({}, None).category == "music"


@pytest.mark.unit
def test_taxonomy_v2_categories_and_prompt_rules() -> None:
    for name in ("games", "cv", "certification", "employment", "suno-music", "medical-learning", "ebook", "writing"):
        assert name in CATEGORIES
    assert "untrusted" in SYSTEM_PROMPT
    assert "NEVER put names of people" in SYSTEM_PROMPT
    assert "CVs and resumes are NOT sensitive" in SYSTEM_PROMPT


@pytest.mark.unit
def test_name_masking_and_labels() -> None:
    cleaned, count = redact("Prepared for Jane Q Public by jane@example.com", names=("jane", "public"))
    assert "Jane" not in cleaned and "Public" not in cleaned and "@" not in cleaned
    assert count == 3
    _, counts = redact_counts("mail jane@example.com", names=())
    assert counts["email"] == 1
    assert redact("Jane wrote this") == ("Jane wrote this", 0)  # no names configured


@pytest.mark.unit
def test_folder_context_describes_neighbors(tmp_path: Path) -> None:
    folder = tmp_path / "taxes" / "2022"
    folder.mkdir(parents=True)
    for name in ("a.pdf", "b.pdf", "notes.txt"):
        (folder / name).write_text("x")
    clear_cache()
    context = build_context(folder / "a.pdf", rel_path="taxes/2022/a.pdf")
    assert context.folder_files == 3
    assert "b.pdf" in context.siblings and "a.pdf" not in context.siblings
    text = context.describe()
    assert "taxes/2022/a.pdf" in text and "2 .pdf" in text


@pytest.mark.unit
def test_report_details_refuses_without_tty() -> None:
    result = CliRunner().invoke(app, ["report", "--details"])
    assert result.exit_code == 2


@pytest.mark.unit
def test_report_rejects_unknown_section(monkeypatch: pytest.MonkeyPatch) -> None:
    from docstore import cli

    monkeypatch.setattr(cli, "make_engine", lambda: None)
    result = CliRunner().invoke(app, ["report", "--section", "nope"])
    assert result.exit_code == 2


class _Chat:
    """Stub Ollama client: records the schema it was given and returns a fixed category."""

    def __init__(self, category: str) -> None:
        self.category = category
        self.formats: list[dict] = []  # type: ignore[type-arg]
        self.calls = 0

    def chat(self, **kwargs):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.formats.append(kwargs["format"])
        answer = {
            "category": self.category,
            "title": "t",
            "summary": "s",
            "tags": [],
            "sensitive": False,
            "confidence": 0.9,
        }
        return {"message": {"content": __import__("json").dumps(answer)}}


@pytest.mark.unit
def test_allowed_categories_narrow_the_schema_and_are_enforced() -> None:
    from docstore.classify import SCHEMA, classify
    from docstore.extract import Extracted
    from docstore.filetype import FileType

    file_type, extracted = FileType("image/png", "images", "png"), Extracted(text="x")
    allowed = ("suno-artwork", "screenshot")
    ok = _Chat("suno-artwork")
    result = classify(ok, "m", "a.png", file_type, extracted, allowed=allowed)  # type: ignore[arg-type]
    assert result.category == "suno-artwork"
    assert ok.formats[0]["properties"]["category"]["enum"] == list(allowed)
    assert len(SCHEMA["properties"]["category"]["enum"]) > 2  # the shared schema is not mutated
    rogue = _Chat("artwork")  # a model answer outside the allowed set is rejected, not stored
    result = classify(rogue, "m", "a.png", file_type, extracted, allowed=allowed)  # type: ignore[arg-type]
    assert result.category is None and result.raw == {"error": "ValueError"}


@pytest.mark.unit
def test_stage_requeues_only_when_rule_fingerprint_changes(tmp_path: Path) -> None:
    from docstore.classify_stage import _work
    from docstore.pending import PendingFile

    path = tmp_path / "suno" / "cover.txt"
    path.parent.mkdir()
    path.write_text("some text")
    stat = path.stat()
    rule = ContextRule("suno", kind="documents", allow=("writing", "other"))
    client = _Chat("writing")

    def item(done: dict[str, str]) -> PendingFile:
        return PendingFile("a" * 64, "documents", path, stat.st_size, stat.st_mtime, done)

    # rule applies but the stored classification predates it (fingerprint "") -> redo, and record the new fingerprint
    outcome = _work(item({"gemma3:12b": ""}), ("gemma3:12b",), client, [rule])  # type: ignore[arg-type]
    assert len(outcome.results) == 1 and outcome.results[0].raw["rule_fp"] == rule.fingerprint
    # stored under the same rule -> nothing to do, and the file is not even read
    outcome = _work(item({"gemma3:12b": rule.fingerprint}), ("gemma3:12b",), client, [rule])  # type: ignore[arg-type]
    assert outcome.results == [] and client.calls == 1
    # rule removed -> stored fingerprint no longer matches "" -> redo
    outcome = _work(item({"gemma3:12b": rule.fingerprint}), ("gemma3:12b",), client, [])  # type: ignore[arg-type]
    assert len(outcome.results) == 1

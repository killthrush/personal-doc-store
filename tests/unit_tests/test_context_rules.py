from pathlib import Path

import pytest
from typer.testing import CliRunner

from docstore.classify import CATEGORIES, SYSTEM_PROMPT, classify_audio, redact, redact_counts
from docstore.cli import app
from docstore.context import build_context, clear_cache
from docstore.rules import ContextRule, load_rules, match_rule


@pytest.mark.unit
def test_default_rules_force_suno_audio_only() -> None:
    rules = load_rules()
    audio = match_rule(rules, "audio", "Downloads/Suno Songs/track.wav")
    assert audio is not None and audio.category == "suno-music"
    image = match_rule(rules, "images", "Downloads/suno/cover.png")
    assert image is not None and image.category is None and image.hint
    assert match_rule(rules, "audio", "Downloads/music/track.wav") is None
    assert match_rule(rules, "audio", "Downloads/suno") is None  # a file named suno is not in a suno folder


@pytest.mark.unit
def test_rule_kind_filter_and_first_match_wins() -> None:
    rules = [ContextRule("a", kind="audio", category="x"), ContextRule("a", category="y")]
    assert match_rule(rules, "audio", "a/f.wav") == rules[0]
    assert match_rule(rules, "images", "a/f.png") == rules[1]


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

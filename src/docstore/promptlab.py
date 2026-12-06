"""Prompt lab: compare prompt variants on a sample of local files. Nothing is stored.

Prints category COUNTS only (never filenames, titles or summaries). Content goes to local Ollama only, as in the
normal classify stage. Used to test prompt changes before bumping PROMPT_VERSION, which forces a full re-run.
"""

import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import ollama
from sqlalchemy import Engine, text

from docstore.classify import CATEGORY_GUIDE, SCHEMA, build_system_prompt, classify
from docstore.context import build_context, relative_path
from docstore.extract import extract
from docstore.filetype import detect

BASELINE_HINT = (
    "Images in this folder are usually cover art or imagery for Suno-generated songs (category suno-artwork), "
    "unless clearly something else such as a screenshot of a document."
)
FOLDER_RULE = (
    "A 'Hint from folder rules' line states how files in this folder are usually categorized. Follow that hint "
    "unless the content clearly contradicts it (for example a screenshot of a document or a personal photo)."
)
STRONG_HINT = (
    "This file is in a Suno folder. Images here are cover art or imagery for Suno songs, so the category is "
    "suno-artwork unless the image is clearly a screenshot, a document, or a personal photo."
)
SUNO_IMAGE_CHOICES = ("suno-artwork", "screenshot", "photo", "other")
GUIDE_REWRITE = {
    **CATEGORY_GUIDE,
    "artwork": "illustrations, designs, drawings, wallpapers, generated art that is NOT in a Suno folder",
    "suno-artwork": "any art image in a Suno folder (cover art, album art, generated imagery for songs); prefer "
    "this over artwork whenever the location mentions suno",
}
ORDERED_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"folder_hint_applies": {"type": "boolean"}, **SCHEMA["properties"]},
    "required": ["folder_hint_applies", *SCHEMA["required"]],
}


@dataclass(frozen=True)
class Variant:
    name: str
    extra_rules: tuple[str, ...] = ()
    guide: dict[str, str] | None = None
    schema: dict[str, Any] | None = None
    hint: str | None = None  # replaces the folder-rule hint when the folder rule would have supplied one
    allow: tuple[str, ...] | None = None  # narrows the category enum for files that match the folder rule
    note: str = ""
    system_prompt: str = field(init=False, default="")

    def __post_init__(self) -> None:
        object.__setattr__(self, "system_prompt", build_system_prompt(self.guide, self.extra_rules))


VARIANTS: dict[str, Variant] = {
    v.name: v
    for v in (
        Variant("baseline", note="current prompt and rule hint"),
        Variant("strong-hint", extra_rules=(FOLDER_RULE,), hint=STRONG_HINT, note="explicit rule + stronger hint"),
        Variant(
            "ordered-schema",
            extra_rules=(FOLDER_RULE,),
            hint=STRONG_HINT,
            schema=ORDERED_SCHEMA,
            note="strong hint + model must state whether the hint applies before choosing",
        ),
        Variant(
            "guide-rewrite",
            extra_rules=(FOLDER_RULE,),
            guide=GUIDE_REWRITE,
            hint=STRONG_HINT,
            note="strong hint + artwork/suno-artwork definitions rewritten",
        ),
        Variant(
            "narrowed-enum",
            allow=SUNO_IMAGE_CHOICES,
            note="baseline prompt; category enum restricted to the allow list in suno folders",
        ),
        Variant(
            "narrowed+hint",
            extra_rules=(FOLDER_RULE,),
            hint=STRONG_HINT,
            allow=SUNO_IMAGE_CHOICES,
            note="strong hint + restricted category enum",
        ),
    )
}

_SAMPLE_SQL = """
    SELECT DISTINCT ON (b.sha256) l.path_raw FROM blob b
    JOIN location l ON l.sha256 = b.sha256 AND l.state <> 'excluded'
    WHERE b.kind = 'images' AND b.size_bytes > 0 AND (lower(l.path) LIKE '%/suno%') = :in_suno
    ORDER BY b.sha256, l.id
"""


def sample_paths(engine: Engine, in_suno: bool, n: int, seed: int) -> list[Path]:
    with engine.connect() as c:
        rows = c.execute(text(_SAMPLE_SQL), {"in_suno": in_suno}).all()
    paths = sorted(Path(os.fsdecode(bytes(row.path_raw))) for row in rows)
    import random

    random.Random(seed).shuffle(paths)
    return paths[:n]


def _hint_for(variant: Variant, in_folder: bool) -> str | None:
    """Folder-rule hint for files in the sampled folder (controls get none). A variant may reword it."""
    return (variant.hint or BASELINE_HINT) if in_folder else None


def run_variant(
    client: ollama.Client,
    model: str,
    variant: Variant,
    paths: list[Path],
    in_folder: bool,
    on_each: Callable[[], None] | None = None,
) -> Counter[str]:
    counts: Counter[str] = Counter()
    for path in paths:
        file_type = detect(path)
        extracted = extract(path, file_type)
        context = build_context(path, relative_path(path))
        result = classify(
            client,
            model,
            path.name,
            file_type,
            extracted,
            context,
            _hint_for(variant, in_folder),
            system_prompt=variant.system_prompt,
            schema=variant.schema,
            allowed=variant.allow if in_folder else None,  # only files the folder rule matches are narrowed
        )
        counts[result.category or "error"] += 1
        if on_each:
            on_each()
    return counts

"""Classify stage: workers read and classify (content stays in worker memory); the main thread persists results."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import ollama
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from docstore import store
from docstore.classify import (
    PROMPT_VERSION,
    RULES_MODEL,
    RULES_VERSION,
    ClassificationResult,
    classify,
    classify_audio,
)
from docstore.context import build_context, relative_path
from docstore.extract import extract
from docstore.filetype import detect
from docstore.pending import PendingFile, pending_classification, still_matches
from docstore.rules import ContextRule, load_rules, match_rule

DEFAULT_MODELS = ("gemma3:12b",)
# Kinds the model may classify from metadata, filename and folder context alone (e.g. an installer).
_META_ONLY_KINDS = ("binaries", "video", "archives", "other")


@dataclass
class ClassifyStats:
    classified: int = 0
    rules: int = 0
    errors: int = 0
    stale: int = 0
    skipped: int = 0
    pending: int = 0


@dataclass
class _Outcome:
    item: PendingFile
    meta: dict[str, object] = field(default_factory=dict)
    results: list[ClassificationResult] = field(default_factory=list)
    stale: bool = False


def _work(item: PendingFile, models: tuple[str, ...], client: ollama.Client, rules: list[ContextRule]) -> _Outcome:
    out = _Outcome(item)
    if not still_matches(item):
        out.stale = True
        return out
    file_type = detect(item.path)
    extracted = extract(item.path, file_type)
    out.meta = dict(extracted.meta)
    rel = relative_path(item.path)
    rule = match_rule(rules, file_type.kind, rel)
    if file_type.kind == "audio":
        if RULES_MODEL not in item.done_models:
            out.results.append(classify_audio(extracted.meta, rule))
        return out
    has_content = bool(extracted.text or extracted.image_jpeg)
    if not has_content and not (file_type.kind in _META_ONLY_KINDS and extracted.meta):
        return out  # nothing for a model to look at
    context = build_context(item.path, rel)
    for model in models:
        if model not in item.done_models:
            out.results.append(
                classify(client, model, item.path.name, file_type, extracted, context, rule.hint if rule else None)
            )
    return out


def classify_pending(
    engine: Engine,
    machine: int,
    client: ollama.Client,
    models: tuple[str, ...] = DEFAULT_MODELS,
    workers: int = 2,
    limit: int | None = None,
    on_progress: Callable[[ClassifyStats], None] | None = None,
) -> ClassifyStats:
    stats = ClassifyStats()
    rules = load_rules()
    items = pending_classification(engine, machine, PROMPT_VERSION, RULES_VERSION)
    items = items[:limit] if limit else items
    stats.pending = len(items)
    with ThreadPoolExecutor(max_workers=workers) as pool, Session(engine) as session:
        for outcome in pool.map(lambda item: _work(item, models, client, rules), items):
            if outcome.stale:
                stats.stale += 1
                continue
            if not outcome.results:
                stats.skipped += 1
                continue
            store.set_meta_if_empty(session, outcome.item.sha256, outcome.meta)
            for result in outcome.results:
                version = RULES_VERSION if result.source == "rules" else PROMPT_VERSION
                store.add_classification(session, outcome.item.sha256, result, version)
                if result.raw.get("error"):
                    stats.errors += 1
                elif result.source == "rules":
                    stats.rules += 1
                else:
                    stats.classified += 1
            store.refresh_blob_state(session, outcome.item.sha256)
            session.commit()
            if on_progress:
                on_progress(stats)
    return stats

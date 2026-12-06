"""docstore command line. Each stage works off catalog state and is resumable."""

import os
import sys
from pathlib import Path
from typing import Annotated

import ollama
import typer
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from docstore import report as reports
from docstore import store
from docstore.audit import audit as run_audit
from docstore.clam import Scanner
from docstore.classify import configured_names
from docstore.classify_stage import DEFAULT_MODELS, ClassifyStats, classify_pending
from docstore.db.session import make_engine
from docstore.filetype import KIND_RULES_VERSION, detect
from docstore.index import IndexStats, index_files
from docstore.malware import ScanStats, scan_pending
from docstore.pending import blobs_needing_retype
from docstore.policy import load_policy, walk
from docstore.scan import stratified_sample

DEFAULT_ROOT = Path.home() / "Downloads"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Personal document store tooling.")


def _machine_name() -> str:
    return os.environ.get("MACHINE_NAME") or os.uname().nodename


def _ollama() -> ollama.Client:
    return ollama.Client(host=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))


def _machine(engine: Engine) -> int:
    with Session(engine) as session:
        machine = store.machine_id(session, _machine_name())
        session.commit()
    return machine


@app.command()
def index(
    root: Annotated[Path, typer.Argument(help="Folder to index")] = DEFAULT_ROOT,
    workers: int = 8,
    limit: Annotated[int | None, typer.Option(help="Index a stratified sample of this many files")] = None,
    seed: int = 1,
    rehash: Annotated[bool, typer.Option(help="Ignore size+mtime and hash everything again")] = False,
    dry_run: Annotated[bool, typer.Option(help="List what would be indexed (counts) and exit")] = False,
) -> None:
    """Hash and catalog files (parallel, incremental)."""
    root = root.expanduser().resolve()
    walked = walk(root, load_policy())
    files = walked.files
    if limit:
        files = stratified_sample(files, root, limit, seed)
    typer.echo(f"{len(files)} files to index under {root}; {len(walked.flags)} paths kept out by policy")
    if dry_run:
        by_rule: dict[tuple[str, str], list[int]] = {}
        for flag in walked.flags:
            entry = by_rule.setdefault((flag.kind, flag.rule), [0, 0, 0])
            entry[0] += 1
            entry[1] += flag.file_count
            entry[2] += flag.size_bytes
        for (kind, rule), (paths, count, size) in sorted(by_rule.items()):
            typer.echo(f"  {kind:14} {rule}: {paths} paths, {count} files, {size / 1e9:.2f} GB")
        for flag in walked.flags:
            if flag.kind in ("credential", "emergency_kit", "repo"):
                typer.echo(f"  [{flag.kind}] {flag.path}")
        return
    engine = make_engine()
    machine = _machine(engine)
    with Session(engine) as session:
        marked = 0
        for flag in walked.flags:
            store.upsert_flag(session, machine, flag)
            marked += store.mark_excluded(session, machine, flag)
        session.commit()
    typer.echo(f"recorded {len(walked.flags)} flags; moved {marked} already-indexed locations to excluded")

    def progress(stats: IndexStats) -> None:
        typer.echo(f"  hashed {stats.hashed}, skipped {stats.skipped}, errors {stats.errors}", err=True)

    stats = index_files(engine, _machine_name(), files, workers=workers, rehash=rehash, on_progress=progress)
    typer.echo(
        f"seen {stats.seen}, skipped (unchanged) {stats.skipped}, hashed {stats.hashed} "
        f"({stats.bytes_hashed / 1e9:.2f} GB), new blobs {stats.new_blobs}, errors {stats.errors}"
    )


@app.command()
def retype() -> None:
    """Re-detect file types for blobs typed under older rules (so new type fixes apply to the catalog)."""
    engine = make_engine()
    machine = _machine(engine)
    items = blobs_needing_retype(engine, machine, KIND_RULES_VERSION)
    changed = missing = 0
    with Session(engine) as session:
        for item in items:
            if not item.path.exists():
                missing += 1
                continue
            file_type = detect(item.path)
            changed += file_type.kind != item.kind
            store.retype_blob(session, item.sha256, file_type)
        session.commit()
    typer.echo(f"re-typed {len(items) - missing} blobs ({changed} changed kind), {missing} files missing")


@app.command()
def malware(workers: int = 4, limit: int | None = None) -> None:
    """ClamAV-scan every blob that has no scan result yet."""
    engine = make_engine()

    def progress(stats: ScanStats) -> None:
        typer.echo(f"  scanned {stats.scanned}, found {stats.found}, errors {stats.errors}", err=True)

    stats = scan_pending(engine, _machine(engine), Scanner(), workers=workers, limit=limit, on_progress=progress)
    typer.echo(f"scanned {stats.scanned}, infected {stats.found}, errors {stats.errors}, stale {stats.stale}")


@app.command()
def classify(
    model: Annotated[list[str] | None, typer.Option("--model", help="Ollama model (repeatable)")] = None,
    workers: int = 2,
    limit: int | None = None,
) -> None:
    """Classify unclassified blobs with local models (resumable; lags behind indexing safely)."""
    engine = make_engine()
    models = tuple(model) if model else DEFAULT_MODELS

    def progress(stats: ClassifyStats) -> None:
        typer.echo(f"  classified {stats.classified}, rules {stats.rules}, errors {stats.errors}", err=True)

    stats = classify_pending(
        engine, _machine(engine), _ollama(), models, workers=workers, limit=limit, on_progress=progress
    )
    typer.echo(
        f"pending {stats.pending}: classified {stats.classified}, rules {stats.rules}, "
        f"errors {stats.errors}, skipped {stats.skipped}, stale {stats.stale}"
    )


@app.command()
def dupes(top: int = 20) -> None:
    """Duplicate groups and reclaimable space."""
    for line in reports.dupes_lines(make_engine(), top):
        typer.echo(line)


@app.command()
def report(
    list_: Annotated[bool, typer.Option("--list", help="Filenames with category and sensitivity flag")] = False,
    limit: int = 50,
    details: Annotated[bool, typer.Option(help="Titles and summaries (interactive terminal only)")] = False,
    review: Annotated[bool, typer.Option(help="List low-confidence / 'other' classifications to review")] = False,
    section: Annotated[
        list[str] | None,
        typer.Option("--section", "-s", help=f"Only these sections (repeatable): {', '.join(reports.SECTIONS)}"),
    ] = None,
) -> None:
    """Aggregate report. `--details` refuses to run unless stdout is a terminal."""
    if details and not sys.stdout.isatty():
        typer.echo("--details needs an interactive terminal (titles and summaries are private).", err=True)
        raise typer.Exit(code=2)
    engine = make_engine()
    try:
        summary = reports.summary_lines(engine, section)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    for line in summary:
        typer.echo(line)
    if list_:
        typer.echo("")
        for line in reports.listing_lines(engine, limit):
            typer.echo(line)
    if review:
        typer.echo("")
        for line in reports.review_lines(engine, limit=limit):
            typer.echo(line)
    if details:
        typer.echo("")
        for line in reports.detail_lines(engine, limit):
            typer.echo(line)


@app.command()
def reconcile() -> None:
    """Recompute every blob's sensitivity from human overrides and current-version classifications."""
    engine = make_engine()
    with Session(engine) as session:
        changed = store.reconcile_sensitivity(session)
        session.commit()
    typer.echo(f"sensitivity updated on {changed} blobs")


@app.command()
def flags(per_kind: int = 100) -> None:
    """Follow-up lists: credentials for 1Password, emergency kits, repos, and what was excluded (paths only)."""
    for line in reports.flag_lines(make_engine(), per_kind):
        typer.echo(line)


@app.command()
def audit(
    names: Annotated[str | None, typer.Option(help="Comma-separated name tokens (default: env REDACT_NAMES)")] = None,
    fix: Annotated[bool, typer.Option(help="Scrub classification titles/summaries in place")] = False,
) -> None:
    """Count leftover identifiers/names in stored text. Prints counts only, never the matches."""
    tokens = tuple(part.strip() for part in names.split(",") if part.strip()) if names else configured_names()
    totals, fixed = run_audit(make_engine(), tokens, fix=fix)
    if not totals:
        typer.echo("no findings")
    for key, n in sorted(totals.items()):
        typer.echo(f"{key}: {n}")
    if fix:
        typer.echo(f"scrubbed rows: {fixed}")


if __name__ == "__main__":
    app()

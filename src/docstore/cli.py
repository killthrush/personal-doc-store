"""docstore command line. Each stage works off catalog state and is resumable."""

import ipaddress
import os
import sys
from pathlib import Path
from typing import Annotated

import ollama
import typer
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from docstore import accounting, agent_registry, policy_rules, store
from docstore import report as reports
from docstore.audit import acknowledge, expunge, meta_findings
from docstore.audit import audit as run_audit
from docstore.clam import Scanner
from docstore.classify import configured_names
from docstore.classify_stage import DEFAULT_MODELS, ClassifyStats, classify_pending
from docstore.db.session import make_engine
from docstore.filetype import KIND_RULES_VERSION, detect
from docstore.index import IndexStats, index_files
from docstore.malware import ScanStats, scan_pending
from docstore.names import canonical_name, set_clean_name
from docstore.pending import blobs_needing_retype
from docstore.policy import SECTIONS, load_policy, walk
from docstore.promptlab import VARIANTS, run_variant, sample_paths
from docstore.rules import ContextRule, add_rule, load_rules, rules_from_toml, set_enabled
from docstore.scan import stratified_sample

DEFAULT_ROOT = Path.home() / "Downloads"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Personal document store tooling.")
rules_app = typer.Typer(no_args_is_help=True, help="Folder-based classification rules (stored in Postgres).")
app.add_typer(rules_app, name="rules")
policy_app = typer.Typer(no_args_is_help=True, help="Personal index-policy rules (stored in Postgres).")
app.add_typer(policy_app, name="policy")
agent_app = typer.Typer(no_args_is_help=True, help="Remote agents: enrollment codes, listing, revocation.")
app.add_typer(agent_app, name="agent")
names_app = typer.Typer(no_args_is_help=True, help="Canonical restore filenames.")
app.add_typer(names_app, name="names")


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
    engine = make_engine()
    if not policy_rules.has_rules(engine):
        typer.echo("no policy rules, so nothing would be kept out: add rules (`task policy -- add|import`)", err=True)
        raise typer.Exit(code=2)
    walked = walk(root, load_policy(policy_rules.load_extra(engine)))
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
def promptlab(
    model: str = "gemma3:12b",
    variant: Annotated[list[str] | None, typer.Option("--variant", "-v", help="Variant name (repeatable)")] = None,
    n: Annotated[int, typer.Option(help="Suno-folder images to sample")] = 20,
    controls: Annotated[int, typer.Option(help="Images from outside suno folders, as false-positive controls")] = 8,
    seed: int = 1,
) -> None:
    """Compare prompt variants on a sample of suno-folder images (counts only; nothing is stored)."""
    names = variant or list(VARIANTS)
    unknown = [name for name in names if name not in VARIANTS]
    if unknown:
        typer.echo(f"unknown variant(s): {', '.join(unknown)}; choose from {', '.join(VARIANTS)}", err=True)
        raise typer.Exit(code=2)
    engine = make_engine()
    client = _ollama()
    in_suno = sample_paths(engine, True, n, seed)
    outside = sample_paths(engine, False, controls, seed)
    typer.echo(f"{len(in_suno)} suno-folder images, {len(outside)} control images; model {model}")
    for name in names:
        spec = VARIANTS[name]
        suno = run_variant(client, model, spec, in_suno, True)
        control = run_variant(client, model, spec, outside, False)
        typer.echo(f"{name}: {spec.note}")
        typer.echo(f"  suno folder: {dict(suno.most_common())}")
        typer.echo(f"  controls:    {dict(control.most_common())}")


@app.command()
def flags(per_kind: int = 100) -> None:
    """Follow-up lists: credentials for 1Password, emergency kits, repos, and what was excluded (paths only)."""
    for line in reports.flag_lines(make_engine(), per_kind):
        typer.echo(line)


@app.command()
def sources(
    source: Annotated[str | None, typer.Option(help="Only this source")] = None,
    expect_files: Annotated[int | None, typer.Option(help="File count the origin reports (e.g. SpiderOak)")] = None,
    expect_bytes: Annotated[int | None, typer.Option(help="Total bytes the origin reports")] = None,
    top: int = 10,
) -> None:
    """Per-source accounting from agent scans: counts, bytes, held-out, unreadable, overlap with other sources."""
    for line in accounting.source_lines(make_engine(), source, expect_files, expect_bytes, top):
        typer.echo(line)


@app.command("expunge")
def expunge_cmd(
    sha: Annotated[str, typer.Argument(help="SHA-256 of the blob (e.g. from `audit --where`)")],
    yes: Annotated[bool, typer.Option("--yes", help="Actually delete (default is a dry run)")] = False,
) -> None:
    """Remove every record of one blob (the only deletion docstore does; never touches files on disk).

    Use it when a file's NAME discloses something: rename the file on disk, expunge, then re-index.
    """
    counts = expunge(make_engine(), sha, execute=yes)
    if not counts["blob"]:
        typer.echo("no such blob", err=True)
        raise typer.Exit(code=1)
    verb = "deleted" if yes else "would delete"
    typer.echo(f"{verb}: " + ", ".join(f"{table} {n}" for table, n in counts.items()))
    if not yes:
        typer.echo("dry run; add --yes to delete. Rename the file on disk first, or re-indexing will add it back.")


@app.command()
def audit(
    names: Annotated[str | None, typer.Option(help="Comma-separated name tokens (default: env REDACT_NAMES)")] = None,
    fix: Annotated[bool, typer.Option(help="Scrub titles, summaries and metadata strings in place")] = False,
    where: Annotated[bool, typer.Option(help="Show the file and metadata field of each finding (no values)")] = False,
    ack: Annotated[str | None, typer.Option(help="SHA-256 of a blob whose metadata finding you reviewed")] = None,
    field: Annotated[str | None, typer.Option(help="With --ack: the metadata field (e.g. pdf_title)")] = None,
    note: Annotated[str | None, typer.Option(help="With --ack: why it is safe")] = None,
) -> None:
    """Count leftover identifiers/names in stored text. Prints counts only, never the matches."""
    if ack or field:
        if not (ack and field):
            typer.echo("--ack and --field go together", err=True)
            raise typer.Exit(code=2)
        if not acknowledge(make_engine(), ack, field, note):
            typer.echo("no such blob or metadata field", err=True)
            raise typer.Exit(code=1)
        typer.echo(f"acknowledged meta.{field} on {ack[:12]}... (applies to the current value only)")
        return
    tokens = tuple(part.strip() for part in names.split(",") if part.strip()) if names else configured_names()
    totals, fixed = run_audit(make_engine(), tokens, fix=fix)
    if not totals:
        typer.echo("no findings")
    for key, n in sorted(totals.items()):
        typer.echo(f"{key}: {n}")
    if fix:
        typer.echo(f"scrubbed rows: {fixed}")
    if where:
        for sha, name, field, label, n in meta_findings(make_engine(), tokens):
            typer.echo(f"  {sha}  {name}  meta.{field}  [{label}]  x{n}")


@rules_app.command("list")
def rules_list() -> None:
    """Show enabled rules in the order they are evaluated."""
    rules = load_rules(make_engine())
    if not rules:
        typer.echo("no rules")
    for r in rules:
        parts = [f"#{r.id}", f"prio {r.priority}", f"folder~'{r.path_contains}'", f"kind={r.kind or '*'}"]
        if r.category:
            parts.append(f"force={r.category}")
        if r.allow:
            parts.append("allow=" + ",".join(r.allow))
        if r.hint:
            parts.append(f"hint={r.hint[:50]}{'...' if len(r.hint) > 50 else ''}")
        parts.append(f"fp={r.fingerprint}")
        typer.echo("  ".join(parts))


@rules_app.command("add")
def rules_add(
    path_contains: Annotated[str, typer.Argument(help="Text matched against folder names (case-insensitive)")],
    kind: Annotated[str | None, typer.Option(help="Only files of this kind (images, audio, ...)")] = None,
    category: Annotated[str | None, typer.Option(help="Forced category (audio only: no model runs)")] = None,
    allow: Annotated[str | None, typer.Option(help="Comma-separated categories the model may choose from")] = None,
    hint: Annotated[str | None, typer.Option(help="Folder-context hint shown to the model")] = None,
    priority: int = 100,
    note: Annotated[str | None, typer.Option(help="Why this rule exists")] = None,
) -> None:
    """Add a rule. Files it matches are re-queued by the next `classify`."""
    rule = ContextRule(
        path_contains=path_contains.strip().lower(),
        kind=kind,
        category=category,
        hint=hint,
        allow=tuple(part.strip() for part in allow.split(",") if part.strip()) if allow else None,
        priority=priority,
    )
    try:
        rule_id = add_rule(make_engine(), rule, note)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    typer.echo(f"added rule #{rule_id} (fp {rule.fingerprint})")


@rules_app.command("import")
def rules_import(file: Path) -> None:
    """Import rules from a local TOML file (keep it out of version control). See config/context_rules.example.toml."""
    try:
        rules = rules_from_toml(file)
    except (ValueError, KeyError, OSError) as error:
        typer.echo(f"cannot import: {error}", err=True)
        raise typer.Exit(code=2) from error
    engine = make_engine()
    for rule in rules:
        typer.echo(f"added rule #{add_rule(engine, rule, f'imported from {file.name}')} (fp {rule.fingerprint})")


@rules_app.command("enable")
def rules_enable(rule_id: int) -> None:
    """Enable a rule."""
    typer.echo("enabled" if set_enabled(make_engine(), rule_id, True) else "no such rule")


@rules_app.command("disable")
def rules_disable(rule_id: int) -> None:
    """Disable a rule (it is kept, so it can be re-enabled)."""
    typer.echo("disabled" if set_enabled(make_engine(), rule_id, False) else "no such rule")


@policy_app.command("list")
def policy_list(section: Annotated[str | None, typer.Option(help="Only this section")] = None) -> None:
    """Show the policy rules by section (the table is the whole policy)."""
    rows = [row for row in policy_rules.list_rules(make_engine()) if section in (None, row[1])]
    if not rows:
        typer.echo("no policy rules: indexing is refused until rules are added (`policy add|import` or a SQL file)")
    current = None
    for rule_id, rule_section, value, enabled, note in rows:
        if rule_section != current:
            current = rule_section
            typer.echo(f"{rule_section}:")
        status = "" if enabled else "  [disabled]"
        typer.echo(f"  #{rule_id}  {value}{status}" + (f"  # {note}" if note and note != "default" else ""))


@policy_app.command("add")
def policy_add(
    section: Annotated[str, typer.Argument(help="One of: " + ", ".join(SECTIONS))],
    value: Annotated[str, typer.Argument(help="Name, extension, glob or path pattern (case-insensitive)")],
    note: Annotated[str | None, typer.Option(help="Why this rule exists")] = None,
) -> None:
    """Add a rule, e.g. `policy add include_paths '*/my games/*'`. Applies at the next index of a folder."""
    try:
        rule_id = policy_rules.add_rule(make_engine(), section, value, note)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    typer.echo(f"added rule #{rule_id}" if rule_id else "rule already exists")


@policy_app.command("import")
def policy_import(file: Path) -> None:
    """Import rules from a local TOML file (keep it out of version control). See config/policy_rules.example.toml."""
    try:
        pairs = policy_rules.rules_from_toml(file)
    except (ValueError, TypeError, OSError) as error:
        typer.echo(f"cannot import: {error}", err=True)
        raise typer.Exit(code=2) from error
    engine = make_engine()
    note = f"imported from {file.name}"
    added = sum(1 for section, value in pairs if policy_rules.add_rule(engine, section, value, note))
    typer.echo(f"added {added} rules ({len(pairs) - added} already present)")


@policy_app.command("enable")
def policy_enable(rule_id: int) -> None:
    """Enable a rule."""
    typer.echo("enabled" if policy_rules.set_enabled(make_engine(), rule_id, True) else "no such rule")


@policy_app.command("disable")
def policy_disable(rule_id: int) -> None:
    """Disable a rule (kept, so it can be re-enabled)."""
    typer.echo("disabled" if policy_rules.set_enabled(make_engine(), rule_id, False) else "no such rule")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Address to listen on (loopback unless explicitly allowed)")] = "127.0.0.1",
    port: int = 8765,
    allow_non_loopback: Annotated[
        bool, typer.Option(help="Listen beyond this machine. A network exposure: only with the user's approval")
    ] = False,
) -> None:
    """Run the agent API server. Loopback only by default."""
    if not _is_loopback(host) and not allow_non_loopback:
        typer.echo(
            f"refusing to listen on {host}: that exposes the server to a network. Pass --allow-non-loopback only "
            "once that address has been approved (the tailnet address, never the LAN).",
            err=True,
        )
        raise typer.Exit(code=2)
    if not _is_loopback(host):
        typer.echo(f"WARNING: listening on {host}:{port}; every agent needs an enrolled token", err=True)
    import uvicorn

    from docstore.server.app import create_app

    uvicorn.run(create_app(make_engine()), host=host, port=port, log_level="info")


@agent_app.command("enroll")
def agent_enroll(name: Annotated[str, typer.Argument(help="Device name, e.g. bradbury")]) -> None:
    """Create a one-time enrollment code for a device (valid 30 minutes, single use)."""
    try:
        code, expires = agent_registry.create_enrollment(make_engine(), name)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=2) from error
    typer.echo(f"enrollment code for '{name}': {code}  (expires {expires:%H:%M:%S})")
    typer.echo("on that device: python3 docstore-agent.pyz enroll --server <server url> --code " + code)


@agent_app.command("list")
def agent_list() -> None:
    """Show enrolled agents, pending enrollments and revoked agents."""
    rows = agent_registry.list_agents(make_engine())
    if not rows:
        typer.echo("no agents")
    for row in rows:
        state = "revoked" if row["revoked_at"] else "enrolled" if row["enrolled_at"] else "pending"
        if row["pending"]:
            state += " (new code outstanding)"
        seen = f"{row['last_seen_at']:%Y-%m-%d %H:%M}" if row["last_seen_at"] else "never"
        details = f"os={row['os'] or '?'}  agent={row['agent_version'] or '?'}  seen {seen}"
        typer.echo(f"{row['name']:20} {state:28} {details}")


@agent_app.command("revoke")
def agent_revoke(name: str) -> None:
    """Revoke an agent's token (its row is kept; re-enroll with a new code to use the name again)."""
    typer.echo("revoked" if agent_registry.revoke(make_engine(), name) else "no such agent")


@names_app.command("show")
def names_show(sha: str) -> None:
    """Show the name a restore would use, and every original name (oldest first)."""
    result = canonical_name(make_engine(), sha)
    if result is None:
        typer.echo("no such blob", err=True)
        raise typer.Exit(code=1)
    name, originals = result
    typer.echo(f"restore name: {name}")
    for original in originals:
        typer.echo(f"  original: {original}")


@names_app.command("set")
def names_set(sha: str, name: str) -> None:
    """Set the canonical restore name for a blob (sanitized for Windows/FAT32)."""
    if not set_clean_name(make_engine(), sha, name):
        typer.echo("no such blob", err=True)
        raise typer.Exit(code=1)
    typer.echo("set; run `names show` to see the result")


@names_app.command("clear")
def names_clear(sha: str) -> None:
    """Remove the override; restores use the oldest original name again."""
    if not set_clean_name(make_engine(), sha, None):
        typer.echo("no such blob", err=True)
        raise typer.Exit(code=1)
    typer.echo("cleared")


if __name__ == "__main__":
    app()

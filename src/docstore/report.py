"""Reports. Aggregates and filenames only by default; titles and summaries are shown only by `detail_lines`, which the
CLI refuses to call unless stdout is an interactive terminal (the assistant must never see them)."""

import os
from pathlib import Path

from sqlalchemy import Engine, text

_LATEST = """
    SELECT DISTINCT ON (sha256, model) sha256, model, category, sensitive, raw
    FROM classification ORDER BY sha256, model, created_at DESC, id DESC
"""


def _gb(value: float) -> str:
    return f"{value / 1e9:.2f} GB"


def summary_lines(engine: Engine) -> list[str]:
    lines: list[str] = []
    with engine.connect() as c:
        blobs, size = c.execute(text("SELECT count(*), COALESCE(sum(size_bytes),0) FROM blob")).one()
        locations = c.execute(text("SELECT count(*) FROM location WHERE state <> 'excluded'")).scalar_one()
        lines.append(f"blobs: {blobs} ({_gb(float(size))}), locations: {locations}")
        lines.append("by kind:")
        for kind, n in c.execute(text("SELECT kind, count(*) FROM blob GROUP BY kind ORDER BY 2 DESC")):
            lines.append(f"  {kind}: {n}")
        lines.append("malware scan:")
        for result, n in c.execute(text("SELECT result, count(*) FROM scan_result GROUP BY result")):
            lines.append(f"  {result}: {n}")
        unscanned = c.execute(
            text(
                "SELECT count(*) FROM blob b WHERE NOT EXISTS "
                "(SELECT 1 FROM scan_result s WHERE s.sha256=b.sha256 AND s.result IN ('ok','found'))"
            )
        ).scalar_one()
        lines.append(f"  pending: {unscanned}")
        lines.append("classification (latest per blob and model):")
        rows = c.execute(
            text(
                f"WITH latest AS ({_LATEST}) SELECT model, count(*), "
                "count(*) FILTER (WHERE raw ->> 'error' IS NOT NULL) FROM latest GROUP BY model ORDER BY model"
            )
        )
        for model, n, errors in rows:
            lines.append(f"  {model}: {n} ({errors} errors)")
        pending = c.execute(
            text(
                "SELECT count(*) FROM blob b WHERE b.size_bytes > 0 AND NOT EXISTS "
                "(SELECT 1 FROM classification c WHERE c.sha256 = b.sha256)"
            )
        ).scalar_one()
        lines.append(f"  unclassified blobs: {pending}")
        lines.append("categories (current classification):")
        for category, n, sensitive in c.execute(
            text(
                "SELECT category, count(*), count(*) FILTER (WHERE sensitive) FROM current_classification "
                "GROUP BY category ORDER BY 2 DESC"
            )
        ):
            lines.append(f"  {category}: {n} ({sensitive} sensitive)")
        stale = c.execute(
            text(
                "SELECT count(*) FROM blob b WHERE b.size_bytes > 0 AND EXISTS "
                "(SELECT 1 FROM classification c WHERE c.sha256 = b.sha256) AND NOT EXISTS "
                "(SELECT 1 FROM current_classification cc WHERE cc.sha256 = b.sha256)"
            )
        ).scalar_one()
        lines.append(f"  (classified only by an older prompt version, awaiting reclassification: {stale})")
    return lines


def listing_lines(engine: Engine, limit: int = 50) -> list[str]:
    """Filenames with current category and sensitivity flag."""
    sql = """
        SELECT b.kind, COALESCE(cc.category, '-'), b.sensitivity, min(loc.name)
        FROM blob b LEFT JOIN current_classification cc ON cc.sha256 = b.sha256
        JOIN location loc ON loc.sha256 = b.sha256 AND loc.state <> 'excluded'
        GROUP BY b.sha256, b.kind, cc.category, b.sensitivity ORDER BY b.kind, 4 LIMIT :limit
    """
    with engine.connect() as c:
        rows = c.execute(text(sql), {"limit": limit})
        return [f"{kind:9} {cats:18} {sens:9} {name}" for kind, cats, sens, name in rows]


def review_lines(engine: Engine, threshold: float = 0.6, limit: int = 100) -> list[str]:
    """Current classifications worth a human look: low confidence or filed as `other`. Filenames only."""
    sql = """
        SELECT cc.category, cc.confidence, cc.source, min(loc.name)
        FROM current_classification cc JOIN location loc ON loc.sha256 = cc.sha256 AND loc.state <> 'excluded'
        WHERE cc.source <> 'human' AND (cc.confidence < :threshold OR cc.category = 'other')
        GROUP BY cc.sha256, cc.category, cc.confidence, cc.source ORDER BY cc.confidence NULLS FIRST, 4 LIMIT :limit
    """
    with engine.connect() as c:
        rows = c.execute(text(sql), {"threshold": threshold, "limit": limit}).all()
    lines = [f"{len(rows)} files to review (confidence < {threshold} or category other):"]
    lines += [f"  {cat:16} {conf if conf is not None else '-':>5} {src:6} {name}" for cat, conf, src, name in rows]
    return lines


def detail_lines(engine: Engine, limit: int = 50) -> list[str]:
    """Titles and summaries. Interactive TTY only; the CLI enforces this."""
    sql = """
        SELECT category, title, summary FROM current_classification WHERE title IS NOT NULL
        ORDER BY created_at DESC LIMIT :limit
    """
    with engine.connect() as c:
        return [f"[{cat}] {title}: {summary}" for cat, title, summary in c.execute(text(sql), {"limit": limit})]


def dupes_lines(engine: Engine, top: int = 20) -> list[str]:
    """Blobs with more than one location, ranked by reclaimable bytes."""
    sql = """
        SELECT b.sha256, b.size_bytes, count(*) AS n, count(DISTINCT l.machine_id) AS machines,
               array_agg(l.path_raw ORDER BY l.id) AS paths
        FROM blob b JOIN location l ON l.sha256 = b.sha256
        WHERE b.size_bytes > 0 AND l.state <> 'excluded'
        GROUP BY b.sha256, b.size_bytes HAVING count(*) > 1
        ORDER BY (count(*) - 1) * b.size_bytes DESC
    """
    with engine.connect() as c:
        groups = c.execute(text(sql)).all()
    reclaim = sum((int(g.n) - 1) * int(g.size_bytes) for g in groups)
    extra = sum(int(g.n) - 1 for g in groups)
    lines = [f"duplicate groups: {len(groups)}, extra copies: {extra}, reclaimable: {_gb(float(reclaim))}"]
    for g in groups[:top]:
        cross = " [cross-machine]" if g.machines > 1 else ""
        lines.append(f"{g.n} copies x {_gb(float(g.size_bytes))}{cross}")
        lines.extend(f"    {Path(os.fsdecode(bytes(raw)))}" for raw in g.paths)
    return lines


def flag_lines(engine: Engine, per_kind: int = 100) -> list[str]:
    """Flagged and excluded paths (paths only, never content): the follow-up lists."""
    headings = {
        "credential": "ADD TO 1PASSWORD (then remove the file yourself)",
        "emergency_kit": "1PASSWORD EMERGENCY KITS: keep OFFLINE, do not store in 1Password",
        "repo": "GIT REPOS (excluded from the store; review individually)",
    }
    lines: list[str] = []
    with engine.connect() as c:
        for kind, heading in headings.items():
            rows = c.execute(
                text("SELECT path, rule, size_bytes, file_count FROM path_flag WHERE kind = :k ORDER BY path LIMIT :n"),
                {"k": kind, "n": per_kind},
            ).all()
            total = c.execute(text("SELECT count(*) FROM path_flag WHERE kind = :k"), {"k": kind}).scalar_one()
            lines.append(f"{heading}: {total}")
            for path, rule, size, files in rows:
                extra = f", {files} files" if kind == "repo" else ""
                lines.append(f"  {path}  [{rule}, {_gb(float(size))}{extra}]")
        lines.append("EXCLUDED FROM BACKUP (by rule): files / size")
        for _kind, rule, n, files, size in c.execute(
            text(
                "SELECT kind, rule, count(*), sum(file_count), COALESCE(sum(size_bytes),0) FROM path_flag "
                "WHERE kind IN ('excluded_dir','excluded_file') GROUP BY kind, rule ORDER BY 5 DESC"
            )
        ):
            lines.append(f"  {rule}: {n} paths, {files} files, {_gb(float(size))}")
    return lines

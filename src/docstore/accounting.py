"""Per-source accounting: what the catalog holds for each scanned tree, and how it compares with other evidence.

The report states facts and never a verdict. Deleting an old copy of a tree (for example a SpiderOak download) is
the user's call, made from this evidence: counts and bytes against the origin's own totals, unreadable files, held-out
paths, scans that did not finish, and how much of the tree's content also exists in another source.
"""

from sqlalchemy import Connection, Engine, text

_SOURCES = (
    "SELECT m.id, m.name FROM machine m WHERE EXISTS (SELECT 1 FROM scan s WHERE s.machine_id = m.id) ORDER BY m.name"
)


def _gb(value: float) -> str:
    return f"{value / 1e9:.2f} GB"


def _scans(c: Connection, machine: int) -> list[str]:
    rows = c.execute(
        text("SELECT id, root, started_at, finished_at, complete FROM scan WHERE machine_id = :m ORDER BY id"),
        {"m": machine},
    ).all()
    done = [r for r in rows if r.complete]
    lines = [f"  scans: {len(rows)} ({len(done)} complete, {len(rows) - len(done)} not complete)"]
    if done:
        last = done[-1]
        when = f"{last.finished_at:%Y-%m-%d %H:%M}"
        lines.append(f"  latest complete scan: #{last.id} of {last.root} finished {when} UTC")
    else:
        lines.append("  NO COMPLETE SCAN YET: every figure below is partial")
    return lines


def _registered(c: Connection, machine: int) -> tuple[list[str], int, int]:
    states = c.execute(
        text("SELECT state, count(*), COALESCE(sum(size_bytes), 0) FROM location WHERE machine_id = :m GROUP BY 1"),
        {"m": machine},
    ).all()
    files = sum(int(r[1]) for r in states)
    size = sum(int(r[2]) for r in states)
    lines = [f"  in the catalog: {files} files, {_gb(size)}"]
    lines += [f"    {r[0]}: {r[1]} files, {_gb(float(r[2]))}" for r in sorted(states, key=lambda r: -int(r[1]))]
    unique, unique_bytes = c.execute(
        text(
            "SELECT count(DISTINCT b.sha256), COALESCE(sum(b.size_bytes), 0) FROM blob b "
            "WHERE b.sha256 IN (SELECT sha256 FROM location WHERE machine_id = :m)"
        ),
        {"m": machine},
    ).one()
    lines.append(
        f"  distinct contents: {unique} ({_gb(float(unique_bytes))}); "
        f"extra copies inside this tree: {files - unique} files, {_gb(size - float(unique_bytes))}"
    )
    return lines, files, size


def _elsewhere(c: Connection, machine: int) -> list[str]:
    row = c.execute(
        text(
            """
            WITH mine AS (SELECT DISTINCT sha256 FROM location WHERE machine_id = :m),
            shared AS (SELECT sha256 FROM mine WHERE EXISTS (
                SELECT 1 FROM location o WHERE o.sha256 = mine.sha256 AND o.machine_id <> :m))
            SELECT (SELECT count(*) FROM mine), (SELECT count(*) FROM shared),
                   COALESCE((SELECT sum(size_bytes) FROM blob WHERE sha256 IN (SELECT sha256 FROM mine)), 0),
                   COALESCE((SELECT sum(size_bytes) FROM blob WHERE sha256 IN (SELECT sha256 FROM shared)), 0)
            """
        ),
        {"m": machine},
    ).one()
    mine, shared, mine_bytes, shared_bytes = int(row[0]), int(row[1]), float(row[2]), float(row[3])
    return [
        f"  contents also found in another source: {shared} of {mine} ({_gb(shared_bytes)} of {_gb(mine_bytes)})",
        f"  contents found ONLY in this source: {mine - shared} ({_gb(mine_bytes - shared_bytes)})",
    ]


def _held_out(c: Connection, machine: int) -> tuple[list[str], int, int]:
    rows = c.execute(
        text(
            "SELECT kind, count(*), COALESCE(sum(file_count), 0), COALESCE(sum(size_bytes), 0) FROM path_flag "
            "WHERE machine_id = :m GROUP BY 1 ORDER BY 3 DESC"
        ),
        {"m": machine},
    ).all()
    files = sum(int(r[2]) for r in rows)
    size = sum(int(r[3]) for r in rows)
    lines = [f"  held out by the policy (not hashed, not copied): {files} files, {_gb(size)}"]
    lines += [f"    {r[0]}: {r[1]} paths, {r[2]} files, {_gb(float(r[3]))}" for r in rows]
    return lines, files, size


def _unreadable(c: Connection, machine: int, show: int) -> tuple[list[str], int]:
    rows = c.execute(
        text(
            "SELECT e.path, e.reason FROM scan_error e JOIN scan s ON s.id = e.scan_id "
            "WHERE s.machine_id = :m AND s.id = (SELECT max(id) FROM scan WHERE machine_id = :m) ORDER BY e.id"
        ),
        {"m": machine},
    ).all()
    lines = [f"  unreadable in the latest scan: {len(rows)}"]
    lines += [f"    {r.path}  ({r.reason})" for r in rows[:show]]
    if len(rows) > show:
        lines.append(f"    ... and {len(rows) - show} more")
    return lines, len(rows)


def _stale(c: Connection, machine: int) -> list[str]:
    count = c.execute(
        text(
            "SELECT count(*) FROM location l WHERE l.machine_id = :m AND l.state <> 'excluded' AND l.seen_at < "
            "(SELECT max(started_at) FROM scan WHERE machine_id = :m AND complete)"
        ),
        {"m": machine},
    ).scalar_one()
    return [f"  catalogued files the latest complete scan did not see: {count}"] if count else []


def _folders(c: Connection, machine: int, top: int) -> list[str]:
    rows = c.execute(
        text(
            "SELECT split_part(path, '/', 2) AS folder, count(*), sum(size_bytes) FROM location "
            "WHERE machine_id = :m AND position('/' IN substr(path, 2)) > 0 GROUP BY 1 ORDER BY 3 DESC LIMIT :n"
        ),
        {"m": machine, "n": top},
    ).all()
    return ["  largest top-level folders:"] + [f"    {r[0]}: {r[1]} files, {_gb(float(r[2]))}" for r in rows]


def _expected(
    walked_files: int, expect_files: int | None, expect_bytes: int | None, registered_bytes: int, held_bytes: int
) -> list[str]:
    lines: list[str] = []
    if expect_files is not None:
        diff = walked_files - expect_files
        lines.append(
            f"  vs expected file count {expect_files}: accounted for {walked_files} "
            f"(registered + held out + unreadable), difference {diff:+d}"
        )
    if expect_bytes is not None:
        accounted = registered_bytes + held_bytes
        lines.append(
            f"  vs expected size {_gb(expect_bytes)}: accounted for {_gb(accounted)} "
            f"(registered + held out; unreadable files have no size), difference {_gb(accounted - expect_bytes)}"
        )
    return lines


def source_lines(
    engine: Engine,
    source: str | None = None,
    expect_files: int | None = None,
    expect_bytes: int | None = None,
    top: int = 10,
    show_errors: int = 20,
) -> list[str]:
    lines: list[str] = []
    with engine.connect() as c:
        sources = [(int(r.id), str(r.name)) for r in c.execute(text(_SOURCES))]
        if source:
            sources = [s for s in sources if s[1] == source]
        if not sources:
            return ["no scanned sources" + (f" named '{source}'" if source else "")]
        for machine, name in sources:
            lines.append(f"source: {name}")
            lines += _scans(c, machine)
            reg_lines, files, size = _registered(c, machine)
            held_lines, held_files, held_bytes = _held_out(c, machine)
            err_lines, errors = _unreadable(c, machine, show_errors)
            lines += reg_lines + _elsewhere(c, machine) + held_lines + err_lines + _stale(c, machine)
            walked = files + held_files + errors
            lines.append(f"  accounted for: {walked} files in total (registered + held out + unreadable)")
            lines += _expected(walked, expect_files, expect_bytes, size, held_bytes)
            lines += _folders(c, machine, top)
            lines.append("")
    lines.append(
        "This report is evidence, not a verdict: it cannot show that a tree's origin holds nothing else. "
        "Before deleting an old copy, also compare totals with the origin and re-download a sample to check by hash."
    )
    return lines

"""The index policy as rules in Postgres (`policy_rule`): the only copy used at run time.

Each rule is a (section, value) pair, e.g. ("include_paths", "*/my games/*") or ("exclude_dir_names", "isos").
Sections are listed in policy.SECTIONS. Values are stored lowercase.
Rules are applied the next time a folder is indexed.
"""

import tomllib
from pathlib import Path

from sqlalchemy import Engine, text

from docstore.policy import (
    CASE_SENSITIVE_SECTIONS,
    NO_EXTENSION,
    SECTIONS,
    parse_content_rule,
)


def _check(section: str, value: str) -> str:
    if section not in SECTIONS:
        raise ValueError(f"unknown section {section!r}; choose from {', '.join(SECTIONS)}")
    value = value.strip()
    if section not in CASE_SENSITIVE_SECTIONS:
        value = value.lower()
    if not value:
        hint = f" (use {NO_EXTENSION} for files without an extension)" if section == "sniff_exts" else ""
        raise ValueError("value is empty" + hint)
    if section == "content_patterns":
        parse_content_rule(value)  # raises ValueError for a malformed rule or regex
    return value


def has_rules(engine: Engine) -> bool:
    """True once any rule exists. An empty table means no policy at all, so indexing refuses to run."""
    with engine.connect() as connection:
        return bool(connection.execute(text("SELECT EXISTS (SELECT 1 FROM policy_rule)")).scalar_one())


def load_extra(engine: Engine) -> dict[str, list[str]]:
    """Enabled rules grouped by section, ready for policy.load_policy(extra=...)."""
    extra: dict[str, list[str]] = {}
    with engine.connect() as connection:
        sql = "SELECT section, value FROM policy_rule WHERE enabled ORDER BY id"
        for section, value in connection.execute(text(sql)):
            extra.setdefault(section, []).append(value)
    return extra


def list_rules(engine: Engine) -> list[tuple[int, str, str, bool, str | None]]:
    with engine.connect() as connection:
        sql = "SELECT id, section, value, enabled, note FROM policy_rule ORDER BY section, id"
        rows = connection.execute(text(sql))
        return [(row.id, row.section, row.value, row.enabled, row.note) for row in rows]


def add_rule(engine: Engine, section: str, value: str, note: str | None = None) -> int | None:
    """Add a rule; returns its id, or None when the same rule already exists."""
    value = _check(section, value)
    sql = (
        "INSERT INTO policy_rule (section, value, note) VALUES (:s, :v, :n) "
        "ON CONFLICT ON CONSTRAINT uq_policy_rule DO NOTHING RETURNING id"
    )
    with engine.begin() as connection:
        return connection.execute(text(sql), {"s": section, "v": value, "n": note}).scalar_one_or_none()


def set_enabled(engine: Engine, rule_id: int, enabled: bool) -> bool:
    with engine.begin() as connection:
        result = connection.execute(
            text("UPDATE policy_rule SET enabled = :e WHERE id = :id"), {"e": enabled, "id": rule_id}
        )
    return bool(result.rowcount)


def rules_from_toml(path: Path) -> list[tuple[str, str]]:
    """Parse a local rules file: top-level keys are sections, each a list of values. Keep it out of version control."""
    data = tomllib.loads(path.read_text())
    pairs: list[tuple[str, str]] = []
    for section, values in data.items():
        for value in values:
            pairs.append((section, _check(section, str(value))))
    return pairs

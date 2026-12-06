"""Context rules: personal, folder-based directives for classification. Stored in Postgres (`context_rule`), never
in the repo. A rule matches when `path_contains` (case-insensitive) appears in a DIRECTORY name of the file's path and
`kind` (if set) equals the file's kind; lowest `priority` then lowest id wins.

A rule can do three things (all optional):
  - `hint`: text shown to the model as folder context (the model still decides).
  - `allow`: the model may only choose among these categories (the JSON-schema enum is narrowed for that call).
  - `category`: a forced category for audio, which is classified by rules without a model.

Each classification stores the matched rule's `fingerprint`, so editing a rule re-queues only the files it matches.
"""

import hashlib
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, text

from docstore.classify import CATEGORIES
from docstore.db.models import KINDS


@dataclass(frozen=True)
class ContextRule:
    path_contains: str  # lowercase substring matched against each directory name
    kind: str | None = None
    category: str | None = None
    hint: str | None = None
    allow: tuple[str, ...] | None = None
    priority: int = 100
    id: int | None = None

    @property
    def fingerprint(self) -> str:
        """Stable hash of what the rule does to a classification (not of where it matches)."""
        payload = json.dumps([self.category, sorted(self.allow or ()), self.hint], sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:12]


def validate(rule: ContextRule) -> None:
    """Raise ValueError when a rule could never work (typos in categories or kinds)."""
    if not rule.path_contains.strip():
        raise ValueError("path_contains is empty")
    if rule.kind is not None and rule.kind not in KINDS:
        raise ValueError(f"unknown kind {rule.kind!r}; choose from {', '.join(KINDS)}")
    named = ([rule.category] if rule.category else []) + list(rule.allow or ())
    bad = [name for name in named if name not in CATEGORIES]
    if bad:
        raise ValueError(f"unknown category: {', '.join(bad)}")
    if not (rule.category or rule.hint or rule.allow):
        raise ValueError("a rule needs at least one of category, allow, hint")


def rules_from_toml(path: Path) -> list[ContextRule]:
    """Parse a local rules file (for `rules import`). Keep such files out of version control."""
    data: dict[str, Any] = tomllib.loads(path.read_text())
    rules = [
        ContextRule(
            path_contains=str(entry["path_contains"]).strip().lower(),
            kind=entry.get("kind"),
            category=entry.get("category"),
            hint=entry.get("hint"),
            allow=tuple(entry["allow"]) if entry.get("allow") else None,
            priority=int(entry.get("priority", 100)),
        )
        for entry in data.get("rule", [])
    ]
    for rule in rules:
        validate(rule)
    return rules


def load_rules(engine: Engine) -> list[ContextRule]:
    sql = (
        "SELECT id, priority, path_contains, kind, category, hint, allow FROM context_rule "
        "WHERE enabled ORDER BY priority, id"
    )
    with engine.connect() as connection:
        return [
            ContextRule(
                id=row.id,
                priority=row.priority,
                path_contains=row.path_contains,
                kind=row.kind,
                category=row.category,
                hint=row.hint,
                allow=tuple(row.allow) if row.allow else None,
            )
            for row in connection.execute(text(sql))
        ]


def add_rule(engine: Engine, rule: ContextRule, note: str | None = None) -> int:
    validate(rule)
    sql = (
        "INSERT INTO context_rule (priority, path_contains, kind, category, allow, hint, note) "
        "VALUES (:priority, :path, :kind, :category, :allow, :hint, :note) RETURNING id"
    )
    with engine.begin() as connection:
        return int(
            connection.execute(
                text(sql),
                {
                    "priority": rule.priority,
                    "path": rule.path_contains.strip().lower(),
                    "kind": rule.kind,
                    "category": rule.category,
                    "allow": list(rule.allow) if rule.allow else None,
                    "hint": rule.hint,
                    "note": note,
                },
            ).scalar_one()
        )


def set_enabled(engine: Engine, rule_id: int, enabled: bool) -> bool:
    with engine.begin() as connection:
        result = connection.execute(
            text("UPDATE context_rule SET enabled = :e WHERE id = :id"), {"e": enabled, "id": rule_id}
        )
    return bool(result.rowcount)


def match_rule(rules: list[ContextRule], kind: str, rel_path: str) -> ContextRule | None:
    directories = [part.lower() for part in Path(rel_path).parts[:-1]]
    for rule in rules:
        if rule.kind and rule.kind != kind:
            continue
        if any(rule.path_contains in directory for directory in directories):
            return rule
    return None

"""Path-based context rules from config/context_rules.toml: explicit signals from folder organization."""

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "config" / "context_rules.toml"


@dataclass(frozen=True)
class ContextRule:
    path_contains: str  # lowercase substring matched against each directory name
    kind: str | None = None
    category: str | None = None  # forced category, for kinds where no model runs
    hint: str | None = None  # shown to the model as a folder-context hint


def load_rules(path: Path | None = None) -> list[ContextRule]:
    path = path or Path(os.environ.get("DOCSTORE_RULES", str(DEFAULT_RULES_PATH)))
    if not path.exists():
        return []
    data = tomllib.loads(path.read_text())
    return [
        ContextRule(
            path_contains=str(entry["path_contains"]).lower(),
            kind=entry.get("kind"),
            category=entry.get("category"),
            hint=entry.get("hint"),
        )
        for entry in data.get("rule", [])
    ]


def match_rule(rules: list[ContextRule], kind: str, rel_path: str) -> ContextRule | None:
    directories = [part.lower() for part in Path(rel_path).parts[:-1]]
    for rule in rules:
        if rule.kind and rule.kind != kind:
            continue
        if any(rule.path_contains in directory for directory in directories):
            return rule
    return None

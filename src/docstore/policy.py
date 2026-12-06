"""Index-time policy: keep repos, dotfiles, logs, app installs and credentials out of the store.

Credentials are flagged (never hashed, read for classification, or stored beyond path and size) so they can be
moved into a password manager; repos are flagged for individual review. Directory rules prune whole subtrees, so
nothing beneath them is hashed. Config: config/policy.toml (override with env DOCSTORE_POLICY).
"""

import os
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "policy.toml"
_SKIP_NAMES = {".ds_store"}
_PEM_WINDOW = 4096


@dataclass(frozen=True)
class Policy:
    emergency_name_contains: tuple[str, ...] = ()
    cred_dir_names: frozenset[str] = frozenset()
    cred_dir_keep: frozenset[str] = frozenset()
    cred_file_names: frozenset[str] = frozenset()
    cred_file_globs: tuple[str, ...] = ()
    cred_name_contains: tuple[str, ...] = ()
    sniff_exts: frozenset[str] = frozenset()
    sniff_max_bytes: int = 65536
    repo_marker: str | None = None
    dotfiles: bool = False
    dir_names: frozenset[str] = frozenset()
    dir_suffixes: tuple[str, ...] = ()
    dir_paths: tuple[tuple[str, ...], ...] = ()
    file_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Flag:
    path: Path
    kind: str  # credential | emergency_kit | repo | excluded_dir | excluded_file
    rule: str
    size_bytes: int = 0
    file_count: int = 1


@dataclass
class WalkResult:
    files: list[Path] = field(default_factory=list)
    flags: list[Flag] = field(default_factory=list)

    def summary(self) -> Counter[tuple[str, str]]:
        counts: Counter[tuple[str, str]] = Counter()
        for flag in self.flags:
            counts[(flag.kind, flag.rule)] += 1
        return counts


def _lower(values: list[str]) -> tuple[str, ...]:
    return tuple(value.lower() for value in values)


def load_policy(path: Path | None = None) -> Policy:
    path = path or Path(os.environ.get("DOCSTORE_POLICY", str(DEFAULT_POLICY_PATH)))
    if not path.exists():
        return Policy()
    data = tomllib.loads(path.read_text())
    emergency, cred, repo, exclude = (data.get(k, {}) for k in ("emergency_kit", "credential", "repo", "exclude"))
    return Policy(
        emergency_name_contains=_lower(emergency.get("name_contains", [])),
        cred_dir_names=frozenset(_lower(cred.get("dir_names", []))),
        cred_dir_keep=frozenset(_lower(cred.get("dir_keep_names", []))),
        cred_file_names=frozenset(_lower(cred.get("file_names", []))),
        cred_file_globs=_lower(cred.get("file_globs", [])),
        cred_name_contains=_lower(cred.get("name_contains", [])),
        sniff_exts=frozenset(_lower(cred.get("sniff_exts", []))),
        sniff_max_bytes=int(cred.get("sniff_max_bytes", 65536)),
        repo_marker=repo.get("marker"),
        dotfiles=bool(exclude.get("dotfiles", False)),
        dir_names=frozenset(_lower(exclude.get("dir_names", []))),
        dir_suffixes=_lower(exclude.get("dir_suffixes", [])),
        dir_paths=tuple(tuple(part for part in entry.lower().split("/")) for entry in exclude.get("dir_paths", [])),
        file_globs=_lower(exclude.get("file_globs", [])),
    )


def _tally(directory: Path) -> tuple[int, int]:
    """File count and total bytes under a directory (stat only; nothing is read)."""
    count = total = 0
    for dirpath, _dirs, names in os.walk(directory, followlinks=False):
        for name in names:
            try:
                total += (Path(dirpath) / name).lstat().st_size
            except OSError:
                continue
            count += 1
    return count, total


def _has_private_key(path: Path, size: int, policy: Policy) -> bool:
    if size == 0 or size > policy.sniff_max_bytes:
        return False
    try:
        with path.open("rb") as handle:
            return b"PRIVATE KEY" in handle.read(_PEM_WINDOW)
    except OSError:
        return False


def _classify_file(path: Path, rel_dir: tuple[str, ...], policy: Policy) -> Flag | None:
    name = path.name.lower()
    try:
        size = path.lstat().st_size
    except OSError:
        return None
    for needle in policy.emergency_name_contains:
        if needle in name:
            return Flag(path, "emergency_kit", f"name:{needle}", size)
    if (
        name in policy.cred_file_names
        or any(fnmatch(name, glob) for glob in policy.cred_file_globs)
        or any(needle in name for needle in policy.cred_name_contains)
    ):
        return Flag(path, "credential", "name", size)
    if path.suffix.lower().lstrip(".") in policy.sniff_exts and _has_private_key(path, size, policy):
        return Flag(path, "credential", "content:private-key", size)
    if policy.dotfiles and name.startswith("."):
        return Flag(path, "excluded_file", "dotfile", size)
    for glob in policy.file_globs:
        if fnmatch(name, glob):
            return Flag(path, "excluded_file", f"glob:{glob}", size)
    return None


def _dir_rule(name: str, rel_parts: tuple[str, ...], policy: Policy) -> str | None:
    lowered = name.lower()
    if policy.dotfiles and lowered.startswith("."):
        return "dotdir"
    if lowered in policy.dir_names:
        return f"dir:{lowered}"
    for suffix in policy.dir_suffixes:
        if lowered.endswith(suffix):
            return f"suffix:{suffix}"
    chain = tuple(part.lower() for part in (*rel_parts, name))
    for sequence in policy.dir_paths:
        if chain[-len(sequence) :] == sequence:
            return "path:" + "/".join(sequence)
    return None


def _flag_credential_dir(directory: Path, policy: Policy, result: WalkResult) -> None:
    for dirpath, _dirs, names in os.walk(directory, followlinks=False):
        for name in sorted(names):
            if name.lower() in policy.cred_dir_keep or name.lower().endswith(".pub"):
                continue
            path = Path(dirpath) / name
            try:
                size = path.lstat().st_size
            except OSError:
                continue
            result.flags.append(Flag(path, "credential", f"dir:{directory.name.lower()}", size))


def walk(root: Path, policy: Policy) -> WalkResult:
    """Files to index plus the flags for everything the policy kept out. Symlinks are never followed."""
    result = WalkResult()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        rel = base.relative_to(root).parts
        if policy.repo_marker and (policy.repo_marker in dirnames or policy.repo_marker in filenames):
            count, total = _tally(base)
            result.flags.append(Flag(base, "repo", "git", total, count))
            dirnames.clear()
            continue
        keep: list[str] = []
        for name in sorted(dirnames):
            path = base / name
            if path.is_symlink():
                continue
            if name.lower() in policy.cred_dir_names:
                _flag_credential_dir(path, policy, result)
                continue
            rule = _dir_rule(name, rel, policy)
            if rule:
                count, total = _tally(path)
                result.flags.append(Flag(path, "excluded_dir", rule, total, count))
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            if name.lower() in _SKIP_NAMES or path.is_symlink():
                continue
            flag = _classify_file(path, rel, policy)
            if flag:
                result.flags.append(flag)
            else:
                result.files.append(path)
    result.files.sort()
    result.flags.sort(key=lambda flag: str(flag.path))
    return result

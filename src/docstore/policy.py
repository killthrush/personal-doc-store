"""Index-time policy: keep repos, dotfiles, logs, app installs and credentials out of the store.

Credentials are flagged (never hashed, read for classification, or stored beyond path and size) so they can be
moved into a password manager; repos are flagged for individual review. Directory rules prune whole subtrees, so
nothing beneath them is hashed. The rules live in Postgres (`policy_rule`, see policy_rules.py), the only copy. Code
keeps the algorithm, not the lists: precedence
(emergency kit > credential > include > repo/dot-folder/app dirs), symlinks never followed, credentials and repos never
rescued by include rules, and the OpenPGP packet parser.

Include rules (`include_paths`, glob patterns on the lowercased absolute path with `/` separators, `*` spans
folders) rescue paths from the exclusion rules (dotfiles, app/cache dirs, log globs). They never override credential
or repo flags. An excluded folder is still entered when an include pattern names it, so e.g. `*/appdata/*/saved games/*`
keeps game saves while the rest of AppData stays out.
"""

import os
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

# Rule sections stored in the database -> (table, key) in the grouped form load_policy builds.
SECTIONS: dict[str, tuple[str, str]] = {
    "emergency_name_contains": ("emergency_kit", "name_contains"),
    "cred_dir_names": ("credential", "dir_names"),
    "cred_dir_keep": ("credential", "dir_keep_names"),
    "cred_file_names": ("credential", "file_names"),
    "cred_file_globs": ("credential", "file_globs"),
    "cred_name_contains": ("credential", "name_contains"),
    "sniff_exts": ("credential", "sniff_exts"),
    "pgp_exts": ("credential", "pgp_exts"),
    "exclude_dir_names": ("exclude", "dir_names"),
    "exclude_dir_suffixes": ("exclude", "dir_suffixes"),
    "exclude_dir_paths": ("exclude", "dir_paths"),
    "exclude_file_globs": ("exclude", "file_globs"),
    "include_paths": ("include", "paths"),
    "repo_marker": ("repo", "marker"),
    "exclude_dotfiles": ("exclude", "dotfiles"),
    "sniff_max_bytes": ("credential", "sniff_max_bytes"),
    "sniff_window_bytes": ("credential", "sniff_window_bytes"),
    "content_patterns": ("credential", "content_patterns"),
    "skip_names": ("exclude", "skip_names"),
}
SCALAR_SECTIONS = frozenset({"repo_marker", "exclude_dotfiles", "sniff_max_bytes", "sniff_window_bytes"})  # last wins
CASE_SENSITIVE_SECTIONS = frozenset({"content_patterns"})  # regexes keep their case; every other value is lowercase
NO_EXTENSION = "<none>"  # stands for the empty extension in sniff_exts (database values cannot be empty)


@dataclass(frozen=True)
class ContentRule:
    """A byte pattern marking key or token material. `exts` (lowercase, "" = no extension) limits where it applies."""

    label: str
    regex: re.Pattern[bytes]
    exts: frozenset[str] | None = None


def parse_content_rule(value: str) -> ContentRule:
    """Parse "label[@ext,ext]=regex". Raises ValueError for a malformed rule or a regex that does not compile."""
    head, sep, pattern = value.partition("=")
    label, _, exts = head.partition("@")
    if not sep or not pattern or not re.fullmatch(r"[a-z0-9-]+", label):
        raise ValueError("content pattern must look like label=regex or label@ext,ext=regex (label: a-z, 0-9, -)")
    try:
        regex = re.compile(pattern.encode("ascii"), re.DOTALL)
    except (re.error, UnicodeEncodeError) as error:
        raise ValueError(f"bad regex: {error}") from error
    extensions = frozenset("" if e == NO_EXTENSION else e for e in exts.lower().split(",") if e) if exts else None
    return ContentRule(label, regex, extensions)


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
    pgp_exts: frozenset[str] = frozenset()
    repo_marker: str | None = None
    dotfiles: bool = False
    dir_names: frozenset[str] = frozenset()
    dir_suffixes: tuple[str, ...] = ()
    dir_paths: tuple[tuple[str, ...], ...] = ()
    file_globs: tuple[str, ...] = ()
    include_paths: tuple[str, ...] = ()
    skip_names: frozenset[str] = frozenset()
    sniff_window: int = 4096
    content_rules: tuple[ContentRule, ...] = ()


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


def load_policy(extra: Mapping[str, Sequence[str]]) -> Policy:
    """Build the policy from rules (section -> values), normally all enabled rows of `policy_rule`."""
    data: dict[str, Any] = {}
    for section, values in extra.items():
        table, key = SECTIONS[section]
        if section in SCALAR_SECTIONS:
            if values:
                raw = values[-1]
                if section == "exclude_dotfiles":
                    parsed: Any = raw in ("true", "1", "yes")
                else:
                    parsed = int(raw) if key.endswith("bytes") else raw
                data.setdefault(table, {})[key] = parsed
            continue
        data.setdefault(table, {}).setdefault(key, [])
        data[table][key] = [*data[table][key], *("" if value == NO_EXTENSION else value for value in values)]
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
        sniff_window=int(cred.get("sniff_window_bytes", 4096)),
        content_rules=tuple(parse_content_rule(value) for value in cred.get("content_patterns", [])),
        pgp_exts=frozenset(_lower(cred.get("pgp_exts", []))),
        repo_marker=repo.get("marker"),
        dotfiles=bool(exclude.get("dotfiles", False)),
        dir_names=frozenset(_lower(exclude.get("dir_names", []))),
        dir_suffixes=_lower(exclude.get("dir_suffixes", [])),
        dir_paths=tuple(tuple(part for part in entry.lower().split("/")) for entry in exclude.get("dir_paths", [])),
        file_globs=_lower(exclude.get("file_globs", [])),
        include_paths=_lower(data.get("include", {}).get("paths", [])),
        skip_names=frozenset(_lower(exclude.get("skip_names", []))),
    )


def _included(path: Path, policy: Policy) -> bool:
    """True when an include pattern matches this file, or this directory (matched with a trailing slash)."""
    if not policy.include_paths:
        return False
    text = path.as_posix().lower()
    return any(fnmatch(text, pattern) or fnmatch(text + "/", pattern) for pattern in policy.include_paths)


def _include_beneath(path: Path, policy: Policy) -> bool:
    """True when an include pattern could still match something deeper under this directory.

    Compared folder by folder: a leading `*` stands for any parent path, a `*` folder for exactly one folder, so only
    the folders along a pattern's route are entered (`*/appdata/*/saved games/*` enters AppData and its immediate
    subfolders, not everything beneath them)."""
    parts = path.as_posix().lower().split("/")
    for pattern in policy.include_paths:
        segments = pattern.split("/")
        anywhere = segments[0] == "*"
        rest = segments[1:] if anywhere else segments
        for start in range(len(parts)) if anywhere else (0,):
            tail = parts[start:]
            if len(tail) < len(rest) and all(fnmatch(part, seg) for part, seg in zip(tail, rest, strict=False)):
                return True
    return False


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


_PGP_SECRET_TAGS = {5, 7}  # secret key, secret subkey
_PGP_PUBLIC_TAGS = {6, 14}  # public key, public subkey


def _pgp_packet_tags(data: bytes) -> set[int]:
    """Packet tags of the leading OpenPGP packets (RFC 4880 headers), within the bytes given."""
    tags: set[int] = set()
    i = 0
    for _ in range(16):
        if i >= len(data) or not data[i] & 0x80:
            break
        first = data[i]
        if first & 0x40:  # new-format header
            tag = first & 0x3F
            if i + 1 >= len(data):
                break
            length = data[i + 1]
            if length < 192:
                header, size = 2, length
            elif length < 224 and i + 2 < len(data):
                header, size = 3, ((length - 192) << 8) + data[i + 2] + 192
            elif length == 255 and i + 5 < len(data):
                header, size = 6, int.from_bytes(data[i + 2 : i + 6], "big")
            else:
                tags.add(tag)
                break
        else:  # old-format header
            tag = (first & 0x3C) >> 2
            kind = first & 0x03
            widths = {0: 1, 1: 2, 2: 4}
            if kind == 3 or i + widths[kind] >= len(data):
                tags.add(tag)
                break
            header, size = 1 + widths[kind], int.from_bytes(data[i + 1 : i + 1 + widths[kind]], "big")
        tags.add(tag)
        i += header + size
    return tags


def pgp_key_kind(data: bytes) -> str | None:
    """Return "secret" or "public" for binary OpenPGP key packets in the leading bytes, else None (e.g. encrypted data).

    Armored keys and GnuPG keybox files are recognized by content patterns (`pgp-*-key` rules), not here."""
    tags = _pgp_packet_tags(data)
    if tags & _PGP_SECRET_TAGS:
        return "secret"
    if tags & _PGP_PUBLIC_TAGS:
        return "public"
    return None


def _content_credential(path: Path, ext: str, size: int, policy: Policy) -> str | None:
    """Name of the rule when the file's first bytes show key or token material, else None. Content stays local."""
    is_pgp_ext = ext in policy.pgp_exts
    if size == 0 or not (is_pgp_ext or (ext in policy.sniff_exts and size <= policy.sniff_max_bytes)):
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(policy.sniff_window)
    except OSError:
        return None
    for rule in policy.content_rules:
        if (rule.exts is None or ext in rule.exts) and rule.regex.search(data):
            return f"content:{rule.label}"
    pgp = pgp_key_kind(data) if is_pgp_ext else None  # binary packets only where the extension says OpenPGP
    return f"content:pgp-{pgp}-key" if pgp else None


def _classify_file(path: Path, policy: Policy, held_rule: str | None = None) -> Flag | None:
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
    rule = _content_credential(path, path.suffix.lower().lstrip("."), size, policy)
    if rule:
        return Flag(path, "credential", rule, size)
    if _included(path, policy):
        return None
    if held_rule:  # inside an excluded folder that was entered only to rescue included paths
        return Flag(path, "excluded_file", held_rule, size)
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
    held: dict[Path, str] = {}  # excluded folders entered because an include rule may rescue something beneath
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        rel = base.relative_to(root).parts
        held_rule = held.get(base)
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
            rule = _dir_rule(name, rel, policy) or held_rule
            if rule and _included(path, policy):
                rule = None
            elif rule and _include_beneath(path, policy):
                held[path] = rule
                rule = None
            if rule:
                count, total = _tally(path)
                result.flags.append(Flag(path, "excluded_dir", rule, total, count))
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            if name.lower() in policy.skip_names or path.is_symlink():
                continue
            flag = _classify_file(path, policy, held_rule)
            if flag:
                result.flags.append(flag)
            else:
                result.files.append(path)
    result.files.sort()
    result.flags.sort(key=lambda flag: str(flag.path))
    return result

"""Folder context for classification: where a file lives and what sits next to it.

Directory structure is a crude but useful signal (a file in `taxes/2022/` is probably a tax record). The listing is
read from disk, not from the sample, so a partial run sees the same neighbors a full run would. Names go only to the
local model.
"""

import os
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

MAX_SIBLINGS = 12
MAX_NAME_CHARS = 60


@dataclass(frozen=True)
class FolderContext:
    rel_path: str
    folder_files: int
    ext_counts: tuple[tuple[str, int], ...]
    siblings: tuple[str, ...]

    def describe(self) -> str:
        counts = ", ".join(f"{count} .{ext}" if ext else f"{count} without extension" for ext, count in self.ext_counts)
        lines = [f"Location: {self.rel_path}", f"The folder holds {self.folder_files} files ({counts})."]
        if self.siblings:
            lines.append("Other files in the folder: " + "; ".join(self.siblings))
        return "\n".join(lines)


@lru_cache(maxsize=4096)
def _listing(folder: str) -> tuple[str, ...]:
    try:
        with os.scandir(folder) as entries:
            return tuple(sorted(entry.name for entry in entries if entry.is_file(follow_symlinks=False)))
    except OSError:
        return ()


def clear_cache() -> None:
    _listing.cache_clear()


def relative_path(path: Path) -> str:
    """Path relative to the home directory when possible (e.g. `Downloads/old mac/...`), else absolute."""
    try:
        return str(path.relative_to(Path.home()))
    except ValueError:
        return str(path)


def build_context(path: Path, rel_path: str | None = None) -> FolderContext:
    names = _listing(str(path.parent))
    others = [name for name in names if name != path.name]
    step = max(1, len(others) // MAX_SIBLINGS)
    siblings = tuple(name[:MAX_NAME_CHARS] for name in others[::step][:MAX_SIBLINGS])
    extensions = Counter(Path(name).suffix.lower().lstrip(".") for name in names)
    return FolderContext(
        rel_path=rel_path or relative_path(path),
        folder_files=len(names),
        ext_counts=tuple(extensions.most_common(4)),
        siblings=siblings,
    )

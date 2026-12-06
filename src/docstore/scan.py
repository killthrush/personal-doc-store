"""Read-only directory listing and stratified sampling for prototype runs."""

import os
import random
from collections import defaultdict
from pathlib import Path

_GROUP_EXTS = {
    "documents": {"pdf", "docx", "doc", "xlsx", "xls", "pptx", "txt", "md", "csv", "rtf", "json", "epub"},
    "images": {"jpg", "jpeg", "png", "gif", "webp", "heic", "tif", "tiff", "bmp", "xcf", "psd", "svg"},
    "audio": {"mp3", "wav", "flac", "ogg", "m4a", "aac", "sid", "mid"},
    "video": {"mp4", "mov", "mkv", "avi", "webm", "m4v"},
    "archives": {"zip", "gz", "tgz", "tar", "7z", "rar", "bz2", "xz"},
}
_SKIP_NAMES = {".DS_Store"}


def list_files(root: Path) -> list[Path]:
    """Regular files under root, without following symlinks. Sorted for determinism."""
    found: list[Path] = []
    for dirpath, _dirs, names in os.walk(root, followlinks=False):
        for name in names:
            path = Path(dirpath) / name
            if name in _SKIP_NAMES or path.is_symlink():
                continue
            found.append(path)
    return sorted(found)


def group_for(path: Path) -> str:
    ext = path.suffix.lower().lstrip(".")
    for group, exts in _GROUP_EXTS.items():
        if ext in exts:
            return group
    return "other"


def _folder_key(path: Path, root: Path) -> str:
    parts = path.relative_to(root).parts[:-1]
    return "/".join(parts[:2])


def stratified_sample(files: list[Path], root: Path, limit: int, seed: int) -> list[Path]:
    """Round-robin across (type group, folder) buckets so small buckets are fully covered and big ones
    do not dominate. Deterministic for a given seed."""
    rng = random.Random(seed)
    buckets: dict[tuple[str, str], list[Path]] = defaultdict(list)
    for path in files:
        buckets[(group_for(path), _folder_key(path, root))].append(path)
    for members in buckets.values():
        rng.shuffle(members)
    order = sorted(buckets, key=lambda key: (len(buckets[key]), key))
    chosen: list[Path] = []
    while len(chosen) < limit and any(buckets[key] for key in order):
        for key in order:
            if buckets[key] and len(chosen) < limit:
                chosen.append(buckets[key].pop())
    return sorted(chosen)

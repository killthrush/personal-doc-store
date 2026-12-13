"""File type detection and the fixed, versioned MIME -> store `kind` mapping (PLAN.md revision 6).

`kind` is only a folder name: nothing reads it for logic. Ambiguous or unknown types map to "other"
instead of a best guess, and a kind is never changed after a file lands.
"""

import mimetypes
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

import puremagic

KIND_RULES_VERSION = 3

_DOCUMENT_MIMES = {
    "application/pdf",
    "application/rtf",
    "text/rtf",
    "application/epub+zip",
    "application/x-mobipocket-ebook",
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "text/plain",
    "text/csv",
    "text/markdown",
}
_DOCUMENT_PREFIXES = (
    "application/vnd.openxmlformats-officedocument.",
    "application/vnd.oasis.opendocument.",
    "application/vnd.ms-excel",
    "application/vnd.ms-word",
    "application/vnd.ms-powerpoint",
)
_BINARY_MIMES = {
    "application/x-msdownload",
    "application/vnd.microsoft.portable-executable",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-mach-binary",
    "application/x-elf",
    "application/x-msi",
    "application/x-ms-installer",
    "application/x-apple-diskimage",
    "application/vnd.android.package-archive",
}
# Generic containers only count as archives when the extension corroborates it.
_GENERIC_ARCHIVE_MIMES = {
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/vnd.rar",
    "application/x-bzip2",
    "application/x-xz",
    "application/zstd",
}
_ARCHIVE_EXTS = {"zip", "gz", "tgz", "tar", "7z", "rar", "bz2", "xz", "zst"}
# Normalize equivalent spellings so one kind of content always gets one extension.
_EXT_ALIASES = {"jpeg": "jpg"}
_TEXT_EXT_MIMES = {"txt": "text/plain", "csv": "text/csv", "md": "text/markdown", "markdown": "text/markdown"}
_OOXML_ROOTS = {
    "word/": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xl/": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt/": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


@dataclass(frozen=True)
class FileType:
    mime: str | None
    kind: str
    ext: str | None


def kind_for(mime: str | None, ext: str) -> str:
    """Pure mapping from MIME type (and bare lowercase extension) to a store kind."""
    if not mime:
        return "other"
    if mime.startswith("image/"):
        return "images"
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("audio/"):
        return "audio"
    if mime in _DOCUMENT_MIMES or mime.startswith(_DOCUMENT_PREFIXES):
        return "documents"
    if mime in _BINARY_MIMES:
        return "binaries"
    if mime in _GENERIC_ARCHIVE_MIMES:
        return "archives" if ext in _ARCHIVE_EXTS else "other"
    return "other"


def _sanitize_ext(value: str) -> str | None:
    value = value.lower().lstrip(".")
    value = _EXT_ALIASES.get(value, value)
    return value if re.fullmatch(r"[a-z0-9]{1,10}", value) else None


def _magic(path: Path) -> tuple[str | None, str | None]:
    try:
        results = puremagic.magic_file(path)
    except puremagic.PureError, ValueError, OSError:  # ValueError: empty or unreadable input
        return None, None
    best = max(results, key=lambda r: r.confidence, default=None)
    if best is None:
        return None, None
    return best.mime_type or None, best.extension or None


def _refine_zip(path: Path) -> str | None:
    """Office Open XML files are zips; identify them from their member names without extracting."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()[:200]
    except zipfile.BadZipFile, OSError:
        return None
    if "[Content_Types].xml" not in names:
        return None
    for root, mime in _OOXML_ROOTS.items():
        if any(name.startswith(root) for name in names):
            return mime
    return None


def detect(path: Path) -> FileType:
    original_ext = _sanitize_ext(path.suffix) or ""
    mime, magic_ext = _magic(path)
    if mime == "application/zip" or (mime and mime.startswith("application/vnd.ms-")):
        # Office files are zips: puremagic sometimes reports a legacy/macro MIME for a plain OOXML package.
        refined = _refine_zip(path)
        if refined:
            magic_ext = None  # the magic extension ("zip", "xlsb", ...) names the wrong format; keep the original
            mime = refined
    if mime == "application/zip" and original_ext == "epub":
        mime, magic_ext = "application/epub+zip", None
    if mime in (None, "text/plain") and original_ext in _TEXT_EXT_MIMES:
        mime = _TEXT_EXT_MIMES[original_ext]
    kind = kind_for(mime, original_ext)
    # Text types keep the original extension (magic reports a generic .txt); others prefer the magic one.
    if mime and not mime.startswith("text/") and magic_ext and _sanitize_ext(magic_ext):
        ext = _sanitize_ext(magic_ext)
    else:
        ext = original_ext or None
    return FileType(mime=mime, kind=kind, ext=ext)


def provisional(name: str) -> FileType:
    """A guess from the file name alone, for files whose bytes this machine has not seen (agent-registered).

    Stored with kind_rules_version 0 so it is replaced by real detection once the bytes arrive.
    """
    ext = _sanitize_ext(Path(name).suffix) or ""
    mime = mimetypes.types_map.get("." + ext) or _TEXT_EXT_MIMES.get(ext)
    return FileType(mime=mime, kind=kind_for(mime, ext), ext=ext or None)

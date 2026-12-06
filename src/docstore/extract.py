"""Metadata and content extraction for classification.

PRIVACY: `Extracted.text` and `Extracted.image_jpeg` hold file content and live in process memory only. They are
handed to local Ollama and then dropped; they are never persisted, logged, or written to disk. `Extracted.meta` is
the only part that may be stored, so it must contain facts about the file (counts, dimensions, tags), not content.
"""

import html
import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import mutagen
import pillow_heif
import pymupdf
from PIL import Image, ImageOps

from docstore.filetype import FileType

pillow_heif.register_heif_opener()

MAX_TEXT_CHARS = 6000
MAX_IMAGE_EDGE = 1024
_MEMBER_READ_LIMIT = 2_000_000
_ZIP_LISTING_LIMIT = 50

_EXIF_MAKE, _EXIF_MODEL, _EXIF_DATETIME = 271, 272, 306
_EXIF_IFD, _EXIF_DATETIME_ORIGINAL, _GPS_IFD = 0x8769, 36867, 0x8825


@dataclass
class Extracted:
    meta: dict[str, Any] = field(default_factory=dict)  # storable: facts about the file, never content
    text: str | None = None  # in memory only
    image_jpeg: bytes | None = None  # in memory only


def _clip(value: str, limit: int = MAX_TEXT_CHARS) -> str:
    return re.sub(r"[ \t]+", " ", value).strip()[:limit]


def _jpeg_bytes(image: Image.Image) -> bytes:
    image = ImageOps.exif_transpose(image) or image
    image.thumbnail((MAX_IMAGE_EDGE, MAX_IMAGE_EDGE))
    if image.mode not in ("RGB", "L"):
        image = image.convert("RGB")
    buffer = io.BytesIO()
    image.save(buffer, format="JPEG", quality=85)
    return buffer.getvalue()


def _pdf(path: Path) -> Extracted:
    out = Extracted()
    with pymupdf.open(path) as doc:
        out.meta["pages"] = doc.page_count
        if doc.needs_pass:
            out.meta["encrypted"] = True
            return out
        info = doc.metadata or {}
        for key in ("title", "author"):
            if info.get(key):
                out.meta[f"pdf_{key}"] = str(info[key])[:200]
        parts: list[str] = []
        for index in range(min(doc.page_count, 5)):
            parts.append(doc[index].get_text())
            if sum(len(part) for part in parts) >= MAX_TEXT_CHARS:
                break
        text = _clip("\n".join(parts))
        if text:
            out.text = text
        elif doc.page_count:
            out.meta["scanned"] = True
            out.image_jpeg = doc[0].get_pixmap(dpi=100).tobytes("jpeg")
    return out


def _read_member(archive: zipfile.ZipFile, name: str) -> str:
    with archive.open(name) as handle:
        return handle.read(_MEMBER_READ_LIMIT).decode("utf-8", "replace")


def _docx(path: Path) -> Extracted:
    with zipfile.ZipFile(path) as archive:
        xml = _read_member(archive, "word/document.xml")
    xml = re.sub(r"</w:p>", "\n", xml)
    text = html.unescape(re.sub(r"<[^>]+>", "", xml))
    return Extracted(meta={"format": "docx"}, text=_clip(text) or None)


def _xlsx(path: Path) -> Extracted:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        workbook = _read_member(archive, "xl/workbook.xml") if "xl/workbook.xml" in names else ""
        strings = _read_member(archive, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else ""
    cells = [html.unescape(match) for match in re.findall(r"<t[^>]*>(.*?)</t>", strings, flags=re.S)]
    return Extracted(
        meta={"format": "xlsx", "sheets": len(re.findall(r"<sheet ", workbook))},
        text=_clip("\n".join(cells[:300])) or None,
    )


def _text_file(path: Path) -> Extracted:
    with path.open("rb") as handle:
        raw = handle.read(8192)
    return Extracted(text=_clip(raw.decode("utf-8", "replace")) or None)


def _image(path: Path) -> Extracted:
    out = Extracted()
    with Image.open(path) as image:
        out.meta.update({"width": image.width, "height": image.height, "format": image.format})
        exif = image.getexif()
        make, model = exif.get(_EXIF_MAKE), exif.get(_EXIF_MODEL)
        if make or model:
            out.meta["camera"] = f"{make or ''} {model or ''}".strip()
        taken = exif.get_ifd(_EXIF_IFD).get(_EXIF_DATETIME_ORIGINAL) or exif.get(_EXIF_DATETIME)
        if taken:
            out.meta["taken"] = str(taken)
        # Presence only: never store coordinates.
        out.meta["has_gps"] = bool(exif.get_ifd(_GPS_IFD))
        out.image_jpeg = _jpeg_bytes(image)
    return out


def _audio(path: Path) -> Extracted:
    out = Extracted()
    audio = mutagen.File(path, easy=True)
    if audio is None:
        return out
    if audio.info is not None:
        length = getattr(audio.info, "length", None)
        if length:
            out.meta["duration_s"] = round(float(length), 1)
        bitrate = getattr(audio.info, "bitrate", None)
        if bitrate:
            out.meta["bitrate"] = int(bitrate)
    tags = audio.tags or {}
    for key in ("title", "artist", "album", "genre", "date"):
        values = tags.get(key)
        if values:
            out.meta[f"tag_{key}"] = str(values[0])[:200]
    return out


def _zip(path: Path) -> Extracted:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    return Extracted(meta={"members": len(names)}, text=_clip("\n".join(names[:_ZIP_LISTING_LIMIT])) or None)


def extract(path: Path, file_type: FileType) -> Extracted:
    """Best-effort extraction. Failures are recorded as `meta["extract_error"]` (exception type only)."""
    mime = file_type.mime or ""
    ext = file_type.ext or ""
    try:
        if mime == "application/pdf":
            return _pdf(path)
        if mime.endswith("wordprocessingml.document"):
            return _docx(path)
        if mime.endswith("spreadsheetml.sheet"):
            return _xlsx(path)
        if file_type.kind == "images":
            return _image(path)
        if file_type.kind == "audio":
            return _audio(path)
        if mime in ("text/plain", "text/csv", "text/markdown") or ext == "json":
            return _text_file(path)
        if file_type.kind == "archives" and mime == "application/zip":
            return _zip(path)
    except Exception as error:  # noqa: BLE001 - extraction must never abort a run; record the type only
        return Extracted(meta={"extract_error": type(error).__name__})
    return Extracted()

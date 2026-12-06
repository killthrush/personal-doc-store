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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import av
import lief
import mutagen
import pefile
import pillow_heif
import pymupdf
from PIL import Image, ImageOps

from docstore.filetype import FileType
from docstore.redact import configured_names, redact

pillow_heif.register_heif_opener()

MAX_TEXT_CHARS = 6000
MAX_IMAGE_EDGE = 1024
_MEMBER_READ_LIMIT = 2_000_000
_ZIP_LISTING_LIMIT = 50

_VIDEO_FRAMES = 4
_FRAME_EDGE = 512
_PE_MIMES = {"application/x-msdownload", "application/vnd.microsoft.portable-executable", "application/x-dosexec"}
_NATIVE_MIMES = {"application/x-mach-binary", "application/x-executable", "application/x-elf"}
_INSTALLER_EXTS = {"dmg", "pkg", "msi", "apk", "deb", "rpm", "appimage"}
_TEXT_MIMES = {"text/plain", "text/csv", "text/markdown", "application/json", "application/xml", "text/xml"}
_TEXT_EXTS = {"json", "m3u", "m3u8", "xml", "yaml", "yml", "ini", "cfg", "toml"}
_VERSION_KEYS = ("ProductName", "CompanyName", "FileDescription", "FileVersion", "OriginalFilename")

_EXIF_MAKE, _EXIF_MODEL, _EXIF_DATETIME = 271, 272, 306
_EXIF_IFD, _EXIF_DATETIME_ORIGINAL, _GPS_IFD = 0x8769, 36867, 0x8825


@dataclass
class Extracted:
    meta: dict[str, Any] = field(default_factory=dict)  # storable: facts about the file, never content
    text: str | None = None  # in memory only
    image_jpeg: bytes | None = None  # in memory only


def _safe(value: object, limit: int = 200) -> str:
    """A string taken from inside a file (title, tag, version info) with identifiers and secrets masked."""
    return redact(str(value)[:limit], configured_names())[0]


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
                out.meta[f"pdf_{key}"] = _safe(info[key])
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
        if not strings:  # inline strings live in the first worksheet instead
            sheets = sorted(name for name in names if name.startswith("xl/worksheets/sheet") and name.endswith(".xml"))
            strings = _read_member(archive, sheets[0]) if sheets else ""
    cells = [html.unescape(match) for match in re.findall(r"<t[^>]*>(.*?)</t>", strings, flags=re.S)]
    if not cells:  # formula-string and numeric cells keep their value in <v>
        cells = [html.unescape(match) for match in re.findall(r"<v>(.*?)</v>", strings, flags=re.S)]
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
            out.meta["camera"] = _safe(f"{make or ''} {model or ''}".strip())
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
            out.meta[f"tag_{key}"] = _safe(values[0])
    return out


def _epub(path: Path) -> Extracted:
    """Title/author/language from the OPF package plus the start of the first chapters."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        container = _read_member(archive, "META-INF/container.xml") if "META-INF/container.xml" in names else ""
        match = re.search(r'full-path="([^"]+)"', container)
        opf = _read_member(archive, match.group(1)) if match and match.group(1) in names else ""
        chapters = sorted(n for n in names if n.lower().endswith((".xhtml", ".html", ".htm")))
        parts = [_read_member(archive, name) for name in chapters[:3]]
    out = Extracted(meta={"format": "epub", "chapters": len(chapters)})
    for key, tag in (("title", "dc:title"), ("author", "dc:creator"), ("language", "dc:language")):
        found = re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", opf, flags=re.S)
        if found:
            out.meta[f"book_{key}"] = _safe(html.unescape(found.group(1)))
    body = html.unescape(re.sub(r"<[^>]+>", " ", " ".join(parts)))
    out.text = _clip(body) or None
    return out


def _zip(path: Path) -> Extracted:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    return Extracted(meta={"members": len(names)}, text=_clip("\n".join(names[:_ZIP_LISTING_LIMIT])) or None)


def _contact_sheet(frames: list[Image.Image]) -> bytes:
    """Tile up to four frames into one image so a single vision call sees the whole video."""
    tiles = []
    for frame in frames:
        tile = frame.convert("RGB")
        tile.thumbnail((_FRAME_EDGE, _FRAME_EDGE))
        tiles.append(tile)
    columns = 2 if len(tiles) > 1 else 1
    rows = (len(tiles) + columns - 1) // columns
    width = max(tile.width for tile in tiles)
    height = max(tile.height for tile in tiles)
    sheet = Image.new("RGB", (width * columns, height * rows), "black")
    for index, tile in enumerate(tiles):
        sheet.paste(tile, ((index % columns) * width, (index // columns) * height))
    return _jpeg_bytes(sheet)


def _video(path: Path) -> Extracted:
    out = Extracted()
    with av.open(str(path)) as container:
        duration = container.duration / av.time_base if container.duration else None
        if duration:
            out.meta["duration_s"] = round(float(duration), 1)
        out.meta["has_audio"] = bool(container.streams.audio)
        for key in ("title", "artist", "comment", "encoder"):
            value = container.metadata.get(key)
            if value:
                out.meta[f"tag_{key}"] = _safe(value)
        if not container.streams.video:
            return out
        stream = container.streams.video[0]
        out.meta.update({"width": stream.width, "height": stream.height, "codec": stream.codec_context.name})
        if stream.average_rate:
            out.meta["fps"] = round(float(stream.average_rate), 1)
        frames: list[Image.Image] = []
        fractions = [0.1, 0.35, 0.6, 0.85] if duration else [0.0]
        for fraction in fractions[:_VIDEO_FRAMES]:
            try:
                if duration:
                    container.seek(int(fraction * duration * av.time_base))
                frame = next(iter(container.decode(stream)))
                frames.append(frame.to_image())
            except StopIteration, av.error.FFmpegError:
                continue
        if frames:
            out.image_jpeg = _contact_sheet(frames)
    return out


def _pe(path: Path) -> Extracted:
    out = Extracted(meta={"format": "pe"})
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            ]
        )
        machines = {value: name for name, value in pefile.MACHINE_TYPE.items() if isinstance(value, int)}
        out.meta["arch"] = machines.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)).removeprefix(
            "IMAGE_FILE_MACHINE_"
        )
        out.meta["dll"] = bool(pe.is_dll())
        subsystems = {value: name for name, value in pefile.SUBSYSTEM_TYPE.items() if isinstance(value, int)}
        subsystem = getattr(pe.OPTIONAL_HEADER, "Subsystem", None)
        if subsystem is not None:
            out.meta["subsystem"] = subsystems.get(subsystem, str(subsystem)).removeprefix("IMAGE_SUBSYSTEM_")
        stamp = pe.FILE_HEADER.TimeDateStamp
        if stamp:
            out.meta["compiled"] = datetime.fromtimestamp(stamp, UTC).date().isoformat()
        out.meta["signed"] = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
        out.meta["sections"] = len(pe.sections)
        imports = [entry.dll.decode("ascii", "replace").lower() for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
        if imports:
            out.meta["imports"] = imports[:12]
        for file_info in getattr(pe, "FileInfo", []) or []:
            for entry in file_info:
                for table in getattr(entry, "StringTable", []):
                    for raw_key, raw_value in table.entries.items():
                        key = raw_key.decode("utf-8", "replace")
                        if key in _VERSION_KEYS:
                            out.meta[f"version_{key}"] = _safe(raw_value.decode("utf-8", "replace"))
    finally:
        pe.close()
    return out


def _native_binary(path: Path) -> Extracted:
    """Mach-O (including universal) and ELF headers through lief: static parsing only."""
    parsed = lief.parse(str(path))
    if parsed is None:
        return Extracted()
    if isinstance(parsed, lief.MachO.FatBinary):
        arches = [str(binary.header.cpu_type).rsplit(".", 1)[-1].lower() for binary in parsed]
        return Extracted(meta={"format": "macho", "arch": arches, "universal": len(arches) > 1})
    if isinstance(parsed, lief.MachO.Binary):
        return Extracted(
            meta={
                "format": "macho",
                "arch": [str(parsed.header.cpu_type).rsplit(".", 1)[-1].lower()],
                "file_type": str(parsed.header.file_type).rsplit(".", 1)[-1].lower(),
            }
        )
    if isinstance(parsed, lief.ELF.Binary):
        return Extracted(
            meta={
                "format": "elf",
                "arch": str(parsed.header.machine_type).rsplit(".", 1)[-1].lower(),
                "file_type": str(parsed.header.file_type).rsplit(".", 1)[-1].lower(),
            }
        )
    return Extracted()


def _binary(path: Path, file_type: FileType) -> Extracted:
    """Static facts only; analyzed files are never executed or mounted."""
    mime, ext = file_type.mime or "", file_type.ext or ""
    if mime in _PE_MIMES:
        return _pe(path)
    out = Extracted()
    if mime in _NATIVE_MIMES:
        out = _native_binary(path)
    if not out.meta:
        out.meta["format"] = ext or "binary"
    if ext in _INSTALLER_EXTS:
        out.meta["installer"] = True
    return out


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
        if file_type.kind == "video":
            return _video(path)
        if file_type.kind == "binaries":
            return _binary(path, file_type)
        if mime in _TEXT_MIMES or ext in _TEXT_EXTS or mime == "application/vnd.apple.mpegurl":
            return _text_file(path)
        if mime == "application/epub+zip":
            return _epub(path)
        if mime == "application/zip":  # includes zips with game/app extensions (.sav, .jar, ...)
            return _zip(path)
    except Exception as error:  # noqa: BLE001 - extraction must never abort a run; record the type only
        return Extracted(meta={"extract_error": type(error).__name__})
    return Extracted(meta={"format": ext or mime or "unknown"})  # nothing to read: filename and folder context only

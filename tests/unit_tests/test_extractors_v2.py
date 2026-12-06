import json
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

import av
import pytest
from PIL import Image

from docstore import filetype
from docstore.classify_stage import _work
from docstore.extract import extract
from docstore.filetype import FileType, detect
from docstore.pending import PendingFile


def _make_video(path: Path, frames: int = 20) -> None:
    with av.open(str(path), "w") as container:
        stream = container.add_stream("mpeg4", rate=10)
        stream.width, stream.height, stream.pix_fmt = 64, 48, "yuv420p"
        for index in range(frames):
            frame = av.VideoFrame.from_image(Image.new("RGB", (64, 48), (index * 10, 40, 80)))
            container.mux(stream.encode(frame))
        container.mux(stream.encode(None))


def _make_pe(path: Path) -> None:
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 0, 1_000_000_000, 0, 0, 224, 0x0102)
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<H", optional, 68, 3)  # console subsystem
    struct.pack_into("<I", optional, 92, 16)
    path.write_bytes(bytes(dos) + b"PE\0\0" + coff + bytes(optional) + bytes(512))


@pytest.mark.unit
def test_video_extracts_metadata_and_contact_sheet(tmp_path: Path) -> None:
    path = tmp_path / "clip.mp4"
    _make_video(path)
    file_type = detect(path)
    assert file_type.kind == "video"
    result = extract(path, file_type)
    assert result.meta["width"] == 64 and result.meta["height"] == 48
    assert result.meta["has_audio"] is False and result.meta["duration_s"] > 0
    assert result.image_jpeg is not None and result.text is None
    with Image.open(__import__("io").BytesIO(result.image_jpeg)) as sheet:
        assert sheet.width >= 64 and sheet.height >= 48


@pytest.mark.unit
def test_corrupt_video_records_error_only(tmp_path: Path) -> None:
    path = tmp_path / "broken.mp4"
    path.write_bytes(b"not a video at all")
    result = extract(path, FileType("video/mp4", "video", "mp4"))
    assert result.meta == {"extract_error": result.meta.get("extract_error")} and result.meta["extract_error"]


@pytest.mark.unit
def test_pe_static_metadata(tmp_path: Path) -> None:
    path = tmp_path / "setup.exe"
    _make_pe(path)
    result = extract(path, FileType("application/x-msdownload", "binaries", "exe"))
    assert result.meta["format"] == "pe"
    assert result.meta["arch"] == "I386"
    assert result.meta["subsystem"] == "WINDOWS_CUI"
    assert result.meta["compiled"] == "2001-09-09"
    assert result.meta["dll"] is False and result.meta["signed"] is False
    assert result.text is None and result.image_jpeg is None


@pytest.mark.unit
def test_native_binary_via_lief() -> None:
    interpreter = Path(sys.executable).resolve()
    result = extract(interpreter, FileType("application/x-mach-binary", "binaries", None))
    assert result.meta.get("format") in {"macho", "elf"} or "extract_error" not in result.meta


@pytest.mark.unit
def test_installer_extension_flagged(tmp_path: Path) -> None:
    path = tmp_path / "app-1.0.dmg"
    path.write_bytes(b"\x00" * 64)
    result = extract(path, FileType("application/x-apple-diskimage", "binaries", "dmg"))
    assert result.meta == {"format": "dmg", "installer": True}


@pytest.mark.unit
def test_playlist_and_json_are_read_as_text(tmp_path: Path) -> None:
    playlist = tmp_path / "list.m3u"
    playlist.write_text("#EXTM3U\nsong.mp3\n")
    assert extract(playlist, FileType("application/vnd.apple.mpegurl", "other", "m3u")).text
    data = tmp_path / "data.json"
    data.write_text('{"a": 1}')
    assert extract(data, FileType("application/json", "other", "json")).text


@pytest.mark.unit
def test_macro_enabled_workbook_is_detected_as_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "history.xlsx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="a"/></sheets></workbook>')
        sheet = "<sheetData><c t='inlineStr'><is><t>Balance</t></is></c></sheetData>"
        archive.writestr("xl/worksheets/sheet1.xml", sheet)
    legacy = "application/vnd.ms-excel.sheet.binary.macroEnabled.12"
    monkeypatch.setattr(filetype, "_magic", lambda _p: (legacy, "xlsb"))
    file_type = detect(path)
    assert (file_type.kind, file_type.ext) == ("documents", "xlsx")
    result = extract(path, file_type)
    assert result.meta["format"] == "xlsx" and result.text and "Balance" in result.text


class _StubClient:
    def __init__(self) -> None:
        self.messages: list[Any] = []

    def chat(self, **kwargs: Any) -> dict[str, Any]:
        self.messages.append(kwargs["messages"])
        answer = {
            "category": "software",
            "title": "An installer",
            "summary": "A Windows executable.",
            "tags": ["installer"],
            "sensitive": False,
            "confidence": 0.8,
        }
        return {"message": {"content": json.dumps(answer)}}


@pytest.mark.unit
def test_stage_classifies_binary_from_metadata_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "setup.exe"
    _make_pe(path)
    # puremagic does not recognize this crude PE (no DOS stub); real executables are detected as below.
    monkeypatch.setattr(
        "docstore.classify_stage.detect", lambda _p: FileType("application/x-msdownload", "binaries", "exe")
    )
    stat = path.stat()
    item = PendingFile("a" * 64, "binaries", path, stat.st_size, stat.st_mtime)
    client = _StubClient()
    outcome = _work(item, ("gemma3:12b",), client, [])  # type: ignore[arg-type]
    assert [r.category for r in outcome.results] == ["software"]
    assert outcome.meta["format"] == "pe"
    prompt = client.messages[0][1]["content"]
    assert '"format": "pe"' in prompt and "setup.exe" in prompt


@pytest.mark.unit
def test_stage_classifies_unreadable_file_from_name_and_context(tmp_path: Path) -> None:
    path = tmp_path / "mystery.weird"
    path.write_bytes(bytes(range(256)) * 4)
    stat = path.stat()
    item = PendingFile("b" * 64, "other", path, stat.st_size, stat.st_mtime)
    client = _StubClient()
    outcome = _work(item, ("gemma3:12b",), client, [])  # type: ignore[arg-type]
    assert len(outcome.results) == 1 and not outcome.stale
    prompt = client.messages[0][1]["content"]
    assert "mystery.weird" in prompt and "Content excerpt" not in prompt


@pytest.mark.unit
def test_zip_with_unusual_extension_lists_members(tmp_path: Path) -> None:
    path = tmp_path / "campaign.sav"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("meta.txt", "x")
        archive.writestr("gamestate", "y")
    result = extract(path, FileType("application/zip", "other", "zip"))
    assert result.meta["members"] == 2 and result.text and "gamestate" in result.text


@pytest.mark.unit
def test_epub_extracts_book_metadata_and_first_chapter(tmp_path: Path) -> None:
    path = tmp_path / "book.epub"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("META-INF/container.xml", '<container><rootfile full-path="OEBPS/content.opf"/></container>')
        archive.writestr(
            "OEBPS/content.opf",
            "<package><metadata><dc:title>A Field Guide</dc:title><dc:creator>Someone</dc:creator>"
            "<dc:language>en</dc:language></metadata></package>",
        )
        archive.writestr("OEBPS/ch1.xhtml", "<html><body><p>Chapter one begins here.</p></body></html>")
    result = extract(path, FileType("application/epub+zip", "documents", "epub"))
    assert result.meta["book_title"] == "A Field Guide" and result.meta["book_language"] == "en"
    assert result.text and "Chapter one begins" in result.text


@pytest.mark.unit
def test_epub_and_mobi_are_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "book.epub"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", "application/epub+zip")
    monkeypatch.setattr(filetype, "_magic", lambda _p: ("application/zip", "zip"))
    assert (detect(path).kind, detect(path).ext) == ("documents", "epub")
    assert filetype.kind_for("application/x-mobipocket-ebook", "mobi") == "documents"
    other = tmp_path / "saves.sav"
    other.write_bytes(b"x")
    assert detect(other).kind == "other"  # a generic zip with a game extension stays "other" (but gets a listing)


@pytest.mark.unit
def test_unknown_types_get_a_format_fallback(tmp_path: Path) -> None:
    path = tmp_path / "data.sqlite"
    path.write_bytes(b"SQLite format 3\x00" + bytes(64))
    assert extract(path, FileType(None, "other", "sqlite")).meta == {"format": "sqlite"}

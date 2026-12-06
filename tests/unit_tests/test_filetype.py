import io
import zipfile
from pathlib import Path

import pymupdf
import pytest
from PIL import Image

from docstore.filetype import detect, kind_for


@pytest.mark.unit
@pytest.mark.parametrize(
    ("mime", "ext", "kind"),
    [
        ("image/jpeg", "jpg", "images"),
        ("video/mp4", "mp4", "video"),
        ("audio/mpeg", "mp3", "audio"),
        ("application/pdf", "pdf", "documents"),
        ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx", "documents"),
        ("text/plain", "txt", "documents"),
        ("application/x-msdownload", "exe", "binaries"),
        ("application/zip", "zip", "archives"),
        ("application/zip", "dat", "other"),  # generic container without corroborating extension
        ("application/octet-stream", "bin", "other"),
        ("application/json", "json", "other"),
        (None, "", "other"),
    ],
)
def test_kind_for(mime: str | None, ext: str, kind: str) -> None:
    assert kind_for(mime, ext) == kind


def _png(path: Path) -> None:
    Image.new("RGB", (8, 8), "red").save(path, format="PNG")


@pytest.mark.unit
def test_detect_image_normalizes_extension(tmp_path: Path) -> None:
    path = tmp_path / "picture.jpeg"
    Image.new("RGB", (8, 8), "blue").save(path, format="JPEG")
    file_type = detect(path)
    assert file_type.kind == "images"
    assert file_type.mime == "image/jpeg"
    assert file_type.ext == "jpg"


@pytest.mark.unit
def test_detect_pdf(tmp_path: Path) -> None:
    path = tmp_path / "doc.pdf"
    document = pymupdf.open()
    document.new_page().insert_text((72, 72), "hello")
    document.save(path)
    assert detect(path).kind == "documents"


@pytest.mark.unit
def test_detect_docx_is_documents_not_archive(tmp_path: Path) -> None:
    path = tmp_path / "letter.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")
    file_type = detect(path)
    assert file_type.kind == "documents"
    assert file_type.mime is not None and file_type.mime.endswith("wordprocessingml.document")


@pytest.mark.unit
def test_generic_zip_needs_corroborating_extension(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.txt", "x")
    as_zip = tmp_path / "bundle.zip"
    as_zip.write_bytes(buffer.getvalue())
    as_dat = tmp_path / "bundle.dat"
    as_dat.write_bytes(buffer.getvalue())
    assert detect(as_zip).kind == "archives"
    assert detect(as_dat).kind == "other"


@pytest.mark.unit
def test_text_file_keeps_original_extension(tmp_path: Path) -> None:
    path = tmp_path / "notes.md"
    path.write_text("# heading\nsome text\n")
    file_type = detect(path)
    assert (file_type.kind, file_type.ext) == ("documents", "md")


@pytest.mark.unit
def test_unknown_binary_is_other(tmp_path: Path) -> None:
    path = tmp_path / "blob.weird"
    path.write_bytes(bytes(range(256)) * 4)
    assert detect(path).kind == "other"


@pytest.mark.unit
def test_empty_file_is_other_and_does_not_raise(tmp_path: Path) -> None:
    path = tmp_path / "empty.html"
    path.write_bytes(b"")
    assert detect(path).kind == "other"

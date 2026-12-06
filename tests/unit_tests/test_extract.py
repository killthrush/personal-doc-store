import io
import json
import zipfile
from pathlib import Path

import pymupdf
import pytest
from PIL import Image

from docstore.extract import extract
from docstore.filetype import detect

MARKER = "ZEBRA-LEDGER-7741"


def _make_pdf(path: Path, text: str | None, image: bytes | None = None) -> None:
    document = pymupdf.open()
    page = document.new_page()
    if text:
        page.insert_text((72, 72), text)
    if image:
        page.insert_image(pymupdf.Rect(72, 100, 272, 300), stream=image)
    document.save(path)


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (64, 48), "green").save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.mark.unit
def test_pdf_text_stays_out_of_meta(tmp_path: Path) -> None:
    path = tmp_path / "ledger.pdf"
    _make_pdf(path, f"Fictional ledger {MARKER}")
    extracted = extract(path, detect(path))
    assert extracted.text is not None and MARKER in extracted.text
    assert extracted.meta["pages"] == 1
    assert MARKER not in json.dumps(extracted.meta)


@pytest.mark.unit
def test_scanned_pdf_falls_back_to_page_image(tmp_path: Path) -> None:
    path = tmp_path / "scan.pdf"
    _make_pdf(path, None, image=_png_bytes())
    extracted = extract(path, detect(path))
    assert extracted.text is None
    assert extracted.meta["scanned"] is True
    assert extracted.image_jpeg is not None and extracted.image_jpeg[:2] == b"\xff\xd8"


@pytest.mark.unit
def test_docx_text_extracted_in_memory_only(tmp_path: Path) -> None:
    path = tmp_path / "letter.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", f"<w:document><w:p><w:t>Memo {MARKER}</w:t></w:p></w:document>")
    extracted = extract(path, detect(path))
    assert extracted.text is not None and MARKER in extracted.text
    assert MARKER not in json.dumps(extracted.meta)


@pytest.mark.unit
def test_xlsx_sheet_count_and_cells(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", "<workbook><sheets><sheet name='A'/><sheet name='B'/></sheets></workbook>")
        archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{MARKER}</t></si></sst>")
    extracted = extract(path, detect(path))
    assert extracted.meta["sheets"] == 2
    assert extracted.text is not None and MARKER in extracted.text
    assert MARKER not in json.dumps(extracted.meta)


@pytest.mark.unit
def test_image_meta_without_gps_coordinates(tmp_path: Path) -> None:
    path = tmp_path / "photo.png"
    Image.new("RGB", (64, 48), "red").save(path, format="PNG")
    extracted = extract(path, detect(path))
    assert extracted.meta["width"] == 64 and extracted.meta["height"] == 48
    assert extracted.meta["has_gps"] is False
    assert extracted.text is None
    assert extracted.image_jpeg is not None and extracted.image_jpeg[:2] == b"\xff\xd8"


@pytest.mark.unit
def test_plain_text_is_read_but_capped(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("hello " * 10_000)
    extracted = extract(path, detect(path))
    assert extracted.text is not None and 0 < len(extracted.text) <= 6000


@pytest.mark.unit
def test_corrupt_file_records_error_type_only(tmp_path: Path) -> None:
    path = tmp_path / "broken.pdf"
    path.write_bytes(b"%PDF-1.4 this is not really a pdf")
    extracted = extract(path, detect(path))
    assert extracted.text is None
    assert "extract_error" in extracted.meta or extracted.meta.get("pages") == 0

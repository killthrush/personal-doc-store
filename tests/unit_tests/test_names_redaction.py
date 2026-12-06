from pathlib import Path

import pymupdf
import pytest

from docstore.extract import extract
from docstore.filetype import FileType
from docstore.names import MAX_NAME_CHARS, sanitize_filename


@pytest.mark.unit
@pytest.mark.parametrize(
    ("name", "ext", "expected"),
    [
        ("report.pdf", None, "report.pdf"),
        ('a<b>c:d"e/f\\g|h?i*j.txt', None, "a_b_c_d_e_f_g_h_i_j.txt"),
        ("trailing dot. ", "txt", "trailing dot.txt"),
        ("CON.txt", None, "_CON.txt"),
        ("nul", "dat", "_nul.dat"),
        ("   ", "png", "unnamed.png"),
        ("no extension", "pdf", "no extension.pdf"),
        ("two   spaces\tand\ttabs.md", None, "two spaces and tabs.md"),
    ],
)
def test_sanitize_filename(name: str, ext: str | None, expected: str) -> None:
    assert sanitize_filename(name, ext) == expected


@pytest.mark.unit
def test_sanitize_filename_truncates_but_keeps_extension() -> None:
    result = sanitize_filename("x" * 500 + ".jpeg")
    assert len(result) == MAX_NAME_CHARS and result.endswith(".jpeg")


@pytest.mark.unit
def test_pdf_title_and_author_are_redacted_before_storage(tmp_path: Path) -> None:
    path = tmp_path / "doc.pdf"
    document = pymupdf.open()
    document.new_page().insert_text((72, 72), "hello")
    document.set_metadata({"title": "Ref ABCD-1234-EFGH-5678", "author": "mail jane@example.com"})
    document.save(path)
    meta = extract(path, FileType("application/pdf", "documents", "pdf")).meta
    assert "ABCD-1234" not in meta["pdf_title"] and "[key]" in meta["pdf_title"]
    assert "@" not in meta["pdf_author"] and "[email]" in meta["pdf_author"]

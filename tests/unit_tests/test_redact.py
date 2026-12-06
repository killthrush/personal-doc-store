import pytest

from docstore.classify import normalize_tags, redact


@pytest.mark.unit
@pytest.mark.parametrize(
    ("text", "forbidden"),
    [
        ("Contact jane.doe@example.com for details", "jane.doe@example.com"),
        ("SSN 123-45-6789 on file", "123-45-6789"),
        ("Account 123456789012 at the bank", "123456789012"),
        ("Call (555) 123-4567 today", "123-4567"),
        ("Card 4111 1111 1111 1111 expires soon", "4111 1111 1111 1111"),
        ("Key ABCD-1234-EFGH-5678 was issued", "ABCD-1234-EFGH-5678"),
        ("Hash 9f86d081884c7d659a2feaa0c55ad015 recorded", "9f86d081884c7d659a2feaa0c55ad015"),
        ("Token Zk3Qp9Xv2Lm8Rt5Wy7Bn4Hd1 leaked", "Zk3Qp9Xv2Lm8Rt5Wy7Bn4Hd1"),
        ("See https://example.com/reset?token=abc123 now", "https://example.com"),
        ("The password is hunter2 for the router", "hunter2"),
        ("login pwd: correct-horse-battery", "correct-horse-battery"),
        ("-----BEGIN RSA PRIVATE KEY-----", "PRIVATE KEY"),
    ],
)
def test_redact_removes_identifiers(text: str, forbidden: str) -> None:
    cleaned, count = redact(text)
    assert forbidden not in cleaned
    assert count >= 1


@pytest.mark.unit
@pytest.mark.parametrize(
    "text",
    [
        "A budget for 2019-2020 with 12 line items",
        "Page 3 of 40 in the quarterly report",
        "A scanned tax form from 2022",
        "Rules reference for a tabletop game",
    ],
)
def test_redact_leaves_ordinary_text_alone(text: str) -> None:
    assert redact(text) == (text, 0)


@pytest.mark.unit
def test_normalize_tags_cleans_dedupes_and_drops_junk() -> None:
    tags = normalize_tags(["  Tax Forms ", "tax forms", "jane@example.com", "", "!!!", "w-4", "x" * 80])
    assert tags[0] == "tax forms"
    assert tags.count("tax forms") == 1
    assert "w-4" in tags
    assert all("@" not in tag for tag in tags)
    assert all(len(tag) <= 40 for tag in tags)

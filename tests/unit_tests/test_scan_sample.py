from pathlib import Path

import pytest

from docstore.hashing import CHUNK_SIZE, sha256_file
from docstore.scan import group_for, list_files, stratified_sample

ROOT = Path("/data")


def _files() -> list[Path]:
    paths = [ROOT / "a" / f"photo{i}.jpg" for i in range(60)]
    paths += [ROOT / "a" / f"song{i}.mp3" for i in range(30)]
    paths += [ROOT / "b" / "report.pdf", ROOT / "b" / "notes.docx", ROOT / "c" / "bundle.zip", ROOT / "c" / "mystery"]
    return paths


@pytest.mark.unit
def test_sample_is_deterministic_and_bounded() -> None:
    first = stratified_sample(_files(), ROOT, 20, seed=7)
    second = stratified_sample(_files(), ROOT, 20, seed=7)
    assert first == second
    assert len(first) == len(set(first)) == 20


@pytest.mark.unit
def test_sample_covers_small_buckets_before_big_ones_dominate() -> None:
    sample = stratified_sample(_files(), ROOT, 8, seed=1)
    names = {path.name for path in sample}
    assert {"report.pdf", "notes.docx", "bundle.zip", "mystery"} <= names


@pytest.mark.unit
def test_sample_larger_than_population_returns_everything() -> None:
    assert len(stratified_sample(_files(), ROOT, 10_000, seed=1)) == len(_files())


@pytest.mark.unit
def test_group_for() -> None:
    assert group_for(Path("x.PDF")) == "documents"
    assert group_for(Path("x.jpeg")) == "images"
    assert group_for(Path("x.flac")) == "audio"
    assert group_for(Path("noext")) == "other"


@pytest.mark.unit
def test_list_files_skips_symlinks_and_ds_store(tmp_path: Path) -> None:
    (tmp_path / "real.txt").write_text("x")
    (tmp_path / ".DS_Store").write_text("x")
    (tmp_path / "link.txt").symlink_to(tmp_path / "real.txt")
    nested = tmp_path / "sub"
    nested.mkdir()
    (nested / "inner.txt").write_text("y")
    assert [p.name for p in list_files(tmp_path)] == ["real.txt", "inner.txt"]  # path order, not name order


@pytest.mark.unit
def test_sha256_known_vector_and_multi_chunk(tmp_path: Path) -> None:
    small = tmp_path / "abc"
    small.write_bytes(b"abc")
    assert sha256_file(small) == ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 3)

    import hashlib

    big = tmp_path / "big"
    payload = b"\x00" * (CHUNK_SIZE * 2 + 5)
    big.write_bytes(payload)
    assert sha256_file(big) == (hashlib.sha256(payload).hexdigest(), len(payload))

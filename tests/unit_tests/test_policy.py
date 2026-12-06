from pathlib import Path

import pytest

from docstore.policy import load_policy, walk


def _touch(path: Path, data: bytes = b"x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _kinds(result, root: Path) -> dict[str, tuple[str, str]]:  # type: ignore[no-untyped-def]
    return {str(flag.path.relative_to(root)): (flag.kind, flag.rule) for flag in result.flags}


@pytest.mark.unit
def test_policy_flags_and_excludes(tmp_path: Path) -> None:
    keep = _touch(tmp_path / "docs" / "report.pdf")
    _touch(tmp_path / "proj" / ".git" / "HEAD")
    _touch(tmp_path / "proj" / "src" / "main.py")  # inside a repo: pruned with it
    _touch(tmp_path / "home" / ".ssh" / "id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----")
    _touch(tmp_path / "home" / ".ssh" / "id_ed25519.pub")  # public: neither flagged nor indexed
    _touch(tmp_path / "home" / ".ssh" / "known_hosts")
    _touch(tmp_path / "keys" / "server.pem", b"-----BEGIN RSA PRIVATE KEY-----\nabc")
    _touch(tmp_path / "keys" / "ca.pem", b"-----BEGIN CERTIFICATE-----\nabc")  # public cert: kept
    _touch(tmp_path / "keys" / "slides.key", b"not a pem")  # Keynote-style .key: kept
    _touch(tmp_path / "keys" / "BitLocker Recovery Key 123.txt", b"x")
    _touch(tmp_path / "pw" / "1Password Emergency Kit A3-XYZ.pdf")
    _touch(tmp_path / "app" / "run.log")
    _touch(tmp_path / "app" / "run.log.1")
    _touch(tmp_path / "web" / "node_modules" / "left-pad" / "index.js")
    _touch(tmp_path / "games" / "steamapps" / "common" / "Game" / "game.exe")
    _touch(tmp_path / "games" / "steamapps" / "userdata" / "save.dat")
    _touch(tmp_path / "Apps" / "Tool.app" / "Contents" / "bin")
    _touch(tmp_path / "notes" / ".hidden")
    _touch(tmp_path / "notes" / ".env", b"TOKEN=1")
    ca = tmp_path / "keys" / "ca.pem"
    slides = tmp_path / "keys" / "slides.key"
    save = tmp_path / "games" / "steamapps" / "userdata" / "save.dat"

    result = walk(tmp_path, load_policy())
    flags = _kinds(result, tmp_path)

    assert flags["proj"] == ("repo", "git")
    assert flags["home/.ssh/id_ed25519"] == ("credential", "dir:.ssh")
    assert "home/.ssh/id_ed25519.pub" not in flags and "home/.ssh/known_hosts" not in flags
    assert flags["keys/server.pem"] == ("credential", "content:private-key")
    assert flags["keys/BitLocker Recovery Key 123.txt"][0] == "credential"
    assert flags["pw/1Password Emergency Kit A3-XYZ.pdf"][0] == "emergency_kit"
    assert flags["notes/.env"][0] == "credential"
    assert flags["notes/.hidden"] == ("excluded_file", "dotfile")
    assert flags["app/run.log"][0] == flags["app/run.log.1"][0] == "excluded_file"
    assert flags["web/node_modules"] == ("excluded_dir", "dir:node_modules")
    assert flags["games/steamapps/common"] == ("excluded_dir", "path:steamapps/common")
    assert flags["Apps/Tool.app"] == ("excluded_dir", "suffix:.app")
    assert set(result.files) == {keep, ca, slides, save}
    assert next(f for f in result.flags if f.kind == "repo").file_count == 2

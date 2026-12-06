from pathlib import Path

import pytest

from docstore.policy import Policy, load_policy, parse_content_rule, walk
from docstore.policy_rules import _check
from tests.unit_tests.policy_fixture import TYPICAL_RULES


def _policy(extra: dict[str, list[str]] | None = None) -> Policy:
    """A typical populated policy plus any extra rules."""
    rules = {section: list(values) for section, values in TYPICAL_RULES.items()}
    for section, values in (extra or {}).items():
        rules.setdefault(section, []).extend(values)
    return load_policy(rules)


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

    result = walk(tmp_path, _policy())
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


def _new_packet(tag: int, body: bytes) -> bytes:
    return bytes([0xC0 | tag, len(body)]) + body


def _old_packet(tag: int, body: bytes) -> bytes:
    return bytes([0x80 | (tag << 2), len(body)]) + body


@pytest.mark.unit
def test_pgp_key_kind_from_packet_structure() -> None:
    from docstore.policy import pgp_key_kind

    secret, public = _new_packet(5, b"\x04" + bytes(20)), _new_packet(6, b"\x04" + bytes(20))
    assert pgp_key_kind(secret) == "secret"
    assert pgp_key_kind(public) == "public"
    assert pgp_key_kind(_old_packet(5, bytes(10))) == "secret"  # old-format header
    assert pgp_key_kind(public + _new_packet(13, b"user id") + _new_packet(7, bytes(8))) == "secret"  # subkey later
    assert pgp_key_kind(_new_packet(18, bytes(30))) is None  # symmetrically encrypted data
    assert pgp_key_kind(_new_packet(1, bytes(30)) + _new_packet(18, bytes(30))) is None  # encrypted message
    assert pgp_key_kind(b"plain text, not pgp") is None
    assert pgp_key_kind(b"") is None
    assert pgp_key_kind(bytes([0xC5])) is None  # truncated header does not crash


@pytest.mark.unit
def test_walk_flags_pgp_keys_but_keeps_encrypted_files(tmp_path: Path) -> None:
    _touch(tmp_path / "keys" / "mine.gpg", _new_packet(5, b"\x04" + bytes(20)))
    _touch(tmp_path / "keys" / "friend.pgp", _new_packet(6, b"\x04" + bytes(20)))
    _touch(tmp_path / "keys" / "armored.asc", b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc")
    encrypted = _touch(tmp_path / "docs" / "taxes.pdf.gpg", _new_packet(1, bytes(20)) + _new_packet(18, bytes(40)))
    result = walk(tmp_path, _policy())
    flags = _kinds(result, tmp_path)
    assert flags["keys/mine.gpg"] == ("credential", "content:pgp-secret-key")
    assert flags["keys/friend.pgp"] == ("credential", "content:pgp-public-key")
    assert flags["keys/armored.asc"][0] == "credential"
    assert "docs/taxes.pdf.gpg" not in flags and encrypted in result.files


@pytest.mark.unit
def test_pgp_keys_are_flagged_whatever_the_extension(tmp_path: Path) -> None:
    _touch(tmp_path / "proof" / "keybase.txt", b"header\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc")
    _touch(tmp_path / "proof" / "notes", b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc")  # no extension
    plain = _touch(tmp_path / "proof" / "readme.txt", b"just words about gpg")
    binary = _touch(tmp_path / "proof" / "blob", _new_packet(5, bytes(20)))  # key-shaped bytes, no PGP extension
    flags = _kinds(walk(tmp_path, _policy()), tmp_path)
    assert flags["proof/keybase.txt"] == ("credential", "content:pgp-public-key")
    assert flags["proof/notes"][0] == "credential"  # the general private-key check may name the rule first
    result = walk(tmp_path, _policy())
    assert plain in result.files and binary in result.files  # binary parse only applies to PGP extensions


@pytest.mark.unit
@pytest.mark.parametrize(
    ("relpath", "data", "rule"),
    [
        ("k/server.rsa", b"-----BEGIN RSA PRIVATE KEY-----\nabc", "content:private-key"),
        ("k/deploy.priv", b"-----BEGIN EC PRIVATE KEY-----\nabc", "content:private-key"),
        ("k/id_rsa.old", b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "content:private-key"),
        ("k/sa.json", b'{"private_key": "-----BEGIN PRIVATE KEY-----\\nabc"}', "content:private-key"),
        ("k/enc.pem", b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc", "content:private-key"),
        ("k/armored.asc", b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc", "content:pgp-secret-key"),
        ("k/putty.txt", b"PuTTY-User-Key-File-3: ssh-rsa\nabc", "content:putty-key"),
        ("k/store.bin", b"\xfe\xed\xfe\xed\x00\x00\x00\x02rest", "content:java-keystore"),
        ("k/rsa.der", b"\x30\x82\x04\xa4\x02\x01\x00\x02\x82\x01\x01", "content:der-private-key"),
        ("k/cloud.txt", b"id = AKIAABCDEFGHIJKLMNOP\n", "content:token"),
        ("k/app.env", b"GITHUB=ghp_" + b"a" * 36, "content:token"),
    ],
)
def test_content_detects_key_and_token_material(tmp_path: Path, relpath: str, data: bytes, rule: str) -> None:
    _touch(tmp_path / relpath, data)
    flags = _kinds(walk(tmp_path, _policy()), tmp_path)
    assert flags[relpath] == ("credential", rule)


@pytest.mark.unit
def test_content_check_leaves_certificates_and_plain_files_alone(tmp_path: Path) -> None:
    files = [
        _touch(tmp_path / "ok" / "cert.der", b"\x30\x82\x03\x10\x30\x82\x02\x00" + bytes(20)),  # certificate
        _touch(tmp_path / "ok" / "cert.pem", b"-----BEGIN CERTIFICATE-----\nabc"),
        _touch(tmp_path / "ok" / "pub.pem", b"-----BEGIN PUBLIC KEY-----\nabc"),
        _touch(tmp_path / "ok" / "notes.txt", b"shopping list: eggs, milk"),
        _touch(tmp_path / "ok" / "data.json", b'{"a": 1}'),
    ]
    result = walk(tmp_path, _policy())
    assert not result.flags
    assert all(f in result.files for f in files)


@pytest.mark.unit
def test_extra_rules_extend_defaults() -> None:
    policy = _policy(extra={"exclude_dir_names": ["isos"], "cred_name_contains": ["wallet seed"]})
    assert "isos" in policy.dir_names and "node_modules" in policy.dir_names  # defaults kept
    assert "wallet seed" in policy.cred_name_contains


@pytest.mark.unit
def test_include_rules_rescue_game_saves_from_excluded_folders(tmp_path: Path) -> None:
    save = _touch(tmp_path / "AppData" / "LocalLow" / "Saved Games" / "slot1.sav")
    hidden_save = _touch(tmp_path / "AppData" / "LocalLow" / "Saved Games" / ".autosave")
    other = _touch(tmp_path / "AppData" / "Local" / "cache.dat")
    loose = _touch(tmp_path / "AppData" / "notes.txt")
    mine = _touch(tmp_path / "Documents" / "My Games" / "Game" / ".config.ini")
    policy = _policy(extra={"include_paths": ["*/appdata/*/saved games/*", "*/my games/*"]})
    result = walk(tmp_path, policy)
    flags = _kinds(result, tmp_path)
    assert {save, hidden_save, mine} <= set(result.files)
    assert other not in result.files and loose not in result.files
    # everything else along the way stays out, and is flagged
    assert flags["AppData/Local/cache.dat"] == ("excluded_file", "dir:appdata")
    assert flags["AppData/notes.txt"] == ("excluded_file", "dir:appdata")


@pytest.mark.unit
def test_include_rules_never_override_credentials(tmp_path: Path) -> None:
    key = _touch(tmp_path / "My Games" / "id_rsa", b"x")
    pem = _touch(tmp_path / "My Games" / "deploy.priv", b"-----BEGIN RSA PRIVATE KEY-----\nabc")
    result = walk(tmp_path, _policy(extra={"include_paths": ["*/my games/*"]}))
    flags = _kinds(result, tmp_path)
    assert flags["My Games/id_rsa"][0] == "credential" and flags["My Games/deploy.priv"][0] == "credential"
    assert key not in result.files and pem not in result.files


@pytest.mark.unit
def test_without_include_rules_appdata_is_pruned(tmp_path: Path) -> None:
    _touch(tmp_path / "AppData" / "LocalLow" / "Saved Games" / "slot1.sav")
    result = walk(tmp_path, _policy())
    assert not result.files and _kinds(result, tmp_path)["AppData"][0] == "excluded_dir"


@pytest.mark.unit
def test_include_rules_do_not_make_unrelated_excluded_folders_walkable(tmp_path: Path) -> None:
    _touch(tmp_path / "proj" / "node_modules" / "pkg" / "index.js")
    _touch(tmp_path / "AppData" / "Local" / "deep" / "er" / "x.dat")
    result = walk(tmp_path, _policy(extra={"include_paths": ["*/appdata/*/saved games/*"]}))
    flags = _kinds(result, tmp_path)
    assert not result.files
    assert flags["proj/node_modules"][0] == "excluded_dir"  # pruned whole
    assert flags["AppData/Local/deep"][0] == "excluded_dir"  # beyond the pattern's route: pruned


@pytest.mark.unit
def test_typical_rules_build_the_expected_policy() -> None:
    policy = _policy()
    assert policy.dotfiles and policy.repo_marker == ".git" and policy.sniff_window == 4096
    assert "" in policy.sniff_exts and ".ds_store" in policy.skip_names and "node_modules" in policy.dir_names
    assert {rule.label for rule in policy.content_rules} >= {"private-key", "token", "java-keystore", "pgp-secret-key"}
    assert Policy() != policy and not Policy().content_rules  # an empty rule set means no policy at all


@pytest.mark.unit
def test_content_patterns_are_validated_and_case_sensitive() -> None:
    assert _check("content_patterns", "token=AKIA[0-9A-Z]{16}") == "token=AKIA[0-9A-Z]{16}"  # case kept
    assert _check("exclude_dir_names", "  ISOS ") == "isos"  # other sections are lowercased
    for bad in ("no-equals-sign", "Bad Label=abc", "x=(unclosed", "x="):
        with pytest.raises(ValueError):
            _check("content_patterns", bad)
    rule = parse_content_rule("der@der,<none>=^abc")
    assert rule.exts == frozenset({"der", ""})


@pytest.mark.unit
def test_personal_content_pattern_flags_a_file(tmp_path: Path) -> None:
    _touch(tmp_path / "notes" / "wallet.txt", b"seed: correct horse WALLETSEED-1234")
    plain = _touch(tmp_path / "notes" / "other.txt", b"nothing here")
    result = walk(tmp_path, _policy({"content_patterns": ["wallet-seed=WALLETSEED-[0-9]+"]}))
    assert _kinds(result, tmp_path)["notes/wallet.txt"] == ("credential", "content:wallet-seed")
    assert plain in result.files


@pytest.mark.unit
def test_extension_limited_pattern_only_applies_to_its_extensions(tmp_path: Path) -> None:
    der_like = b"\x30\x82\x04\xa4\x02\x01\x00\x02\x82\x01\x01"
    _touch(tmp_path / "a" / "key.der", der_like)
    _touch(tmp_path / "a" / "noext", der_like)
    other = _touch(tmp_path / "a" / "notes.txt", der_like)  # .txt is sniffed but the DER rule is not for .txt
    result = walk(tmp_path, _policy())
    flags = _kinds(result, tmp_path)
    assert flags["a/key.der"][1] == "content:der-private-key" and flags["a/noext"][1] == "content:der-private-key"
    assert other in result.files


@pytest.mark.unit
def test_empty_policy_flags_and_excludes_nothing(tmp_path: Path) -> None:
    key = _touch(tmp_path / ".ssh" / "id_rsa", b"-----BEGIN RSA PRIVATE KEY-----")
    assert walk(tmp_path, load_policy({})).files == [key]  # why indexing refuses to run without rules

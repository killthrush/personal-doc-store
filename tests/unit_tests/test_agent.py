import ast
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from docstore.agent import config
from docstore.agent_registry import CODE_ALPHABET, hash_secret, new_code, normalize_code
from docstore.cli import app
from docstore.server.app import FailureLimiter

AGENT_DIR = Path(__file__).resolve().parents[2] / "src" / "docstore" / "agent"
ALLOWED_DOCSTORE_IMPORTS = ("docstore.agent", "docstore.policy")


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


@pytest.mark.unit
def test_agent_imports_only_the_standard_library_and_docstore_policy() -> None:
    """The agent must install anywhere without compiling anything: stdlib plus the shared policy module only."""
    stdlib = set(sys.stdlib_module_names)
    offenders: list[str] = []
    for path in sorted(AGENT_DIR.glob("*.py")):
        for name in _imports(path):
            top = name.split(".")[0]
            if top in stdlib:
                continue
            if top == "docstore" and (name == "docstore" or name.startswith(ALLOWED_DOCSTORE_IMPORTS)):
                continue
            if top == "docstore" and name.rsplit(".", 1)[0].startswith(ALLOWED_DOCSTORE_IMPORTS):
                continue
            offenders.append(f"{path.name}: {name}")
    assert not offenders, offenders


@pytest.mark.unit
def test_config_round_trip_and_private_file(tmp_path: Path) -> None:
    path = tmp_path / "agent" / "config.json"
    saved = config.save(config.Config(server="http://127.0.0.1:8765", name="bradbury", token="secret-token"), path)
    assert config.load(saved) == config.Config("http://127.0.0.1:8765", "bradbury", "secret-token")
    if os.name == "posix":
        assert stat.S_IMODE(saved.stat().st_mode) == 0o600


@pytest.mark.unit
def test_config_save_tightens_an_existing_world_readable_file(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    path.write_text("{}")
    path.chmod(0o644)
    config.save(config.Config("http://localhost:1", "x", "t"), path)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.unit
def test_config_load_errors_are_clear(tmp_path: Path) -> None:
    with pytest.raises(config.ConfigError, match="not enrolled"):
        config.load(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"server": "x"}))
    with pytest.raises(config.ConfigError, match="not a valid"):
        config.load(bad)


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8765",
        "http://localhost:8765/",
        "http://100.100.190.82:8765",
        "http://bqp-fun-mac.tail13e6ef.ts.net:8765",
        "http://[fd7a:115c:a1e0::1]:8765",
        "https://example.com",
    ],
)
def test_server_urls_that_are_accepted(url: str) -> None:
    assert config.check_server_url(url) == url.rstrip("/")


@pytest.mark.unit
@pytest.mark.parametrize(
    "url", ["http://192.168.4.64:8765", "http://example.com", "http://8.8.8.8", "ftp://127.0.0.1", "not a url", ""]
)
def test_server_urls_that_are_refused(url: str) -> None:
    with pytest.raises(config.ConfigError):
        config.check_server_url(url)


@pytest.mark.unit
def test_insecure_http_must_be_explicit() -> None:
    assert config.check_server_url("http://192.168.4.64:8765", allow_insecure_http=True) == "http://192.168.4.64:8765"


@pytest.mark.unit
def test_codes_are_typable_and_normalized() -> None:
    code = new_code()
    assert len(code) == 14 and code.count("-") == 2
    assert all(ch in CODE_ALPHABET or ch == "-" for ch in code)
    assert normalize_code(code.lower().replace("-", " ")) == code
    for bad in ("", "short", "ABCD-EFGH-IJK", "0000-0000-0000", code + "X"):
        with pytest.raises(ValueError):
            normalize_code(bad)


@pytest.mark.unit
def test_secrets_are_hashed_not_stored_raw() -> None:
    assert hash_secret("abc") != "abc" and len(hash_secret("abc")) == 64
    assert hash_secret("abc") == hash_secret("abc") != hash_secret("abd")


@pytest.mark.unit
def test_failure_limiter_blocks_then_recovers() -> None:
    now = [0.0]
    limiter = FailureLimiter(limit=3, window=60.0, clock=lambda: now[0])
    for _ in range(3):
        assert not limiter.blocked()
        limiter.record()
    assert limiter.blocked()
    now[0] = 61.0
    assert not limiter.blocked()


@pytest.mark.unit
@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.4.64", "100.100.190.82", "example.com", "::"])
def test_serve_refuses_to_listen_beyond_loopback_without_the_flag(host: str) -> None:
    # Refuses before any server or socket is created, so this never touches the network.
    result = CliRunner().invoke(app, ["serve", "--host", host])
    assert result.exit_code == 2
    assert "refusing to listen" in result.output


@pytest.mark.unit
def test_built_agent_is_one_standard_library_file_that_runs(tmp_path: Path) -> None:
    import subprocess
    import zipfile

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    try:
        from build_agent import build
    finally:
        sys.path.pop(0)
    target = build(tmp_path / "docstore-agent.pyz")
    with zipfile.ZipFile(target) as archive:
        names = set(archive.namelist())
    assert "__main__.py" in names and "docstore/policy.py" in names and "docstore/agent/cli.py" in names
    assert not any(name.startswith(("docstore/db", "docstore/server", "docstore/cli")) for name in names)
    env = {"DOCSTORE_AGENT_CONFIG": str(tmp_path / "none.json"), "PATH": os.environ.get("PATH", "")}
    version = subprocess.run([sys.executable, "-I", str(target), "--version"], capture_output=True, text=True, env=env)
    assert version.returncode == 0 and "docstore-agent" in version.stdout
    status = subprocess.run([sys.executable, "-I", str(target), "status"], capture_output=True, text=True, env=env)
    assert status.returncode == 1 and "not enrolled" in status.stderr

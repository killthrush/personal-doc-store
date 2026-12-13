"""The server container installs only the `server` dependency group, so the server must not import anything else."""

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2]
HEAVY = ("pymupdf", "av", "lief", "PIL", "ollama", "clamd", "mutagen", "pillow_heif", "pefile", "onnxruntime")


def test_server_does_not_import_the_heavy_stack() -> None:
    code = (
        f"import sys, docstore.server.app, docstore.server.__main__\nprint(sorted(set({HEAVY!r}) & set(sys.modules)))"
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]", out.stdout


def test_server_dependency_group_lists_what_the_server_needs() -> None:
    declared = tomllib.loads((ROOT / "pyproject.toml").read_text())["dependency-groups"]["server"]
    names = {entry.split(">")[0].split("[")[0] for entry in declared}
    assert names == {"alembic", "fastapi", "psycopg", "puremagic", "sqlalchemy", "uvicorn"}


def test_compose_publishes_the_server_on_loopback_unless_told_otherwise() -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    assert '"${AGENT_BIND:-127.0.0.1}:${AGENT_PORT:-8765}:8765"' in compose
    assert "0.0.0.0:" not in compose  # the in-container bind address is set via DOCSTORE_SERVER_HOST, never published
